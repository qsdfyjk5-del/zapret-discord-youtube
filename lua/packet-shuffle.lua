--[[

PACKET SHUFFLE ANTIDPI MODULE FOR ZAPRET2 (winws2 / nfqws2)

Provides randomized and structured out-of-order packet shuffling with decoy
interleaving for TCP and UDP traffic:

  * multishuffle - splits TCP payload into N segments (with optional jitter
                   and auto-chunking), sends segments in shuffled out-of-order
                   sequence, and optionally interleaves fooled fake decoys.
  * hostshuffle  - targets TLS SNI / HTTP Host range, slices the hostname into
                   multiple randomized fragments, shuffles all segments, and
                   interleaves spoofed fake host decoys.
  * udp_shuffle  - mixes real UDP/QUIC/Discord datagrams into a shuffled burst
                   of heterogeneous decoy blobs with optional random padding.

Requires zapret-lib.lua to be loaded first.
Compatible with LuaJIT 2.1 / Lua 5.1.

]]

if _G.__PACKET_SHUFFLE_LOADED then return end
_G.__PACKET_SHUFFLE_LOADED = true

local function ps_dlog(msg)
	if DLOG then DLOG(msg) end
end

local function ps_has_fooling(arg)
	if not arg then return false end
	return (arg.ip_ttl ~= nil)
		or (arg.ip6_ttl ~= nil)
		or (arg.ip_autottl ~= nil)
		or (arg.ip6_autottl ~= nil)
		or (arg.ip6_hopbyhop ~= nil)
		or (arg.ip6_hopbyhop2 ~= nil)
		or (arg.ip6_destopt ~= nil)
		or (arg.ip6_destopt2 ~= nil)
		or (arg.ip6_routing ~= nil)
		or (arg.ip6_ah ~= nil)
		or (arg.tcp_seq ~= nil)
		or (arg.tcp_ack ~= nil)
		or (arg.tcp_ts ~= nil)
		or (arg.tcp_md5 ~= nil)
		or (arg.tcp_flags_set ~= nil)
		or (arg.tcp_flags_unset ~= nil)
		or (arg.badsum ~= nil)
		or (arg.fool ~= nil and #tostring(arg.fool) > 0)
end

local function ps_opts_orig(desync)
	return {
		rawsend = rawsend_opts_base(desync),
		reconstruct = {},
		ipfrag = desync.arg.ipfrag and desync.arg or {},
		ipid = desync.arg,
		fooling = {tcp_ts_up = desync.arg.tcp_ts_up}
	}
end

local function ps_opts_fake(desync, no_repeats)
	return {
		rawsend = no_repeats and rawsend_opts_base(desync) or rawsend_opts(desync),
		reconstruct = reconstruct_opts(desync),
		ipfrag = {},
		ipid = desync.arg,
		fooling = desync.arg
	}
end

local function ps_dedup_sort_positions(pos, max_len)
	local seen = {}
	local out = {}
	for _, p in ipairs(pos) do
		local n = math.floor(tonumber(p) or 0)
		if n >= 2 and n <= max_len and not seen[n] then
			seen[n] = true
			table.insert(out, n)
		end
	end
	table.sort(out)
	return out
end

local function ps_split_csv(s)
	local list = {}
	if not s then return list end
	for item in string.gmatch(s, "[^,]+") do
		local trimmed = string.match(item, "^%s*(.-)%s*$")
		if trimmed and #trimmed > 0 then
			table.insert(list, trimmed)
		end
	end
	return list
end

local function ps_build_split_positions(data, l7payload, arg)
	local len = #data
	if len < 2 then return {} end

	local spos = arg.pos or "2,midsld"
	local pos = resolve_multi_pos(data, l7payload, spos) or {}
	delete_pos_1(pos)

	local jitter = tonumber(arg.jitter) or 0
	if jitter > 0 and len >= 3 then
		for i = 1, #pos do
			local delta = math.random(-jitter, jitter)
			local np = pos[i] + delta
			if np < 2 then np = 2 end
			if np > len then np = len end
			pos[i] = np
		end
	end

	pos = ps_dedup_sort_positions(pos, len)

	local chunks = tonumber(arg.chunks) or 0
	local target_splits = 0
	if chunks >= 2 then
		target_splits = math.min(chunks - 1, len - 1)
	elseif #pos == 0 then
		-- Ensure at least one split when markers didn't resolve
		target_splits = 1
	end

	while #pos < target_splits do
		-- Find the widest current gap between boundaries [1 .. len+1]
		local best_start, best_end, best_gap = 1, len + 1, 0
		local prev = 1
		for i = 1, #pos do
			local gap = pos[i] - prev
			if gap > best_gap then
				best_gap = gap
				best_start = prev
				best_end = pos[i]
			end
			prev = pos[i]
		end
		local tail_gap = (len + 1) - prev
		if tail_gap > best_gap then
			best_gap = tail_gap
			best_start = prev
			best_end = len + 1
		end

		if best_gap < 2 then
			break
		end

		local lo = best_start + 1
		local hi = best_end - 1
		if best_gap >= 6 then
			-- Keep extra splits away from extreme edges of wide gaps
			local margin = math.floor(best_gap / 5)
			if lo + margin <= hi - margin then
				lo = lo + margin
				hi = hi - margin
			end
		end
		local cut = (lo == hi) and lo or math.random(lo, hi)
		table.insert(pos, cut)
		pos = ps_dedup_sort_positions(pos, len)
	end

	return pos
end

local function ps_build_segments(data, pos)
	local segs = {}
	for i = 0, #pos do
		local pos_start = pos[i] or 1
		local pos_end = (i < #pos) and (pos[i + 1] - 1) or #data
		if pos_start <= pos_end then
			table.insert(segs, {
				idx = #segs + 1,
				start = pos_start,
				stop = pos_end,
				seq = pos_start - 1,
				part = string.sub(data, pos_start, pos_end)
			})
		end
	end
	return segs
end

local function ps_is_ascending(order)
	for i = 1, #order do
		if order[i] ~= i then return false end
	end
	return true
end

local function ps_shuffle_indices(count, mode)
	local order = {}
	for i = 1, count do order[i] = i end
	if count < 2 then return order end

	mode = mode or "shuffle_nofirst"

	if mode == "reverse" then
		local rev = {}
		for i = count, 1, -1 do
			table.insert(rev, i)
		end
		return rev
	elseif mode == "evenodd" then
		local res = {}
		for i = 2, count, 2 do
			table.insert(res, i)
		end
		local last_odd = (count % 2 == 1) and count or (count - 1)
		for i = last_odd, 1, -2 do
			table.insert(res, i)
		end
		return res
	elseif mode == "outside_in" then
		local res = {}
		local left = 2
		local right = count
		local pick_right = true
		while left <= right do
			if pick_right then
				table.insert(res, right)
				right = right - 1
			else
				table.insert(res, left)
				left = left + 1
			end
			pick_right = not pick_right
		end
		table.insert(res, 1)
		return res
	elseif mode == "shuffle" or mode == "shuffle_nofirst" then
		for i = count, 2, -1 do
			local j = math.random(1, i)
			order[i], order[j] = order[j], order[i]
		end
		if mode == "shuffle_nofirst" then
			if order[1] == 1 then
				local swap_idx = math.random(2, count)
				order[1], order[swap_idx] = order[swap_idx], order[1]
			end
		end
		if ps_is_ascending(order) then
			order[1], order[count] = order[count], order[1]
		end
		return order
	else
		error("packet-shuffle: bad order '" .. tostring(mode) .. "'")
	end
end

local function ps_prepare_seqovl(desync, seg1)
	local seqovl = tonumber(desync.arg.seqovl) or 0
	if seqovl <= 0 then
		return seg1.part, seg1.seq, 0
	end
	local pat = "\x00"
	if desync.arg.seqovl_pattern then
		if desync.arg.optional and not blob_exist(desync, desync.arg.seqovl_pattern) then
			ps_dlog("packet-shuffle: seqovl_pattern '" .. desync.arg.seqovl_pattern .. "' not found, using zero pattern")
		else
			pat = blob(desync, desync.arg.seqovl_pattern)
		end
	end
	return pattern(pat, 1, seqovl) .. seg1.part, seg1.seq - seqovl, seqovl
end

local function ps_load_blob_list(desync, csv_str)
	local names = ps_split_csv(csv_str)
	local loaded = {}
	for _, name in ipairs(names) do
		if desync.arg.optional and not blob_exist(desync, name) then
			ps_dlog("packet-shuffle: optional blob '" .. name .. "' not found, skipped")
		else
			local b = blob(desync, name)
			if desync.reasm_data and desync.arg.tls_mod then
				local pl = tls_mod_shim(desync, b, desync.arg.tls_mod, desync.reasm_data)
				if pl then b = pl end
			end
			table.insert(loaded, {name = name, data = b})
		end
	end
	return loaded
end

local function ps_send_tcp_shuffled(desync, data, segs, fake_mode, fake_host_range)
	local order_mode = desync.arg.order or "shuffle_nofirst"
	local perm = ps_shuffle_indices(#segs, order_mode)

	local opts_orig = ps_opts_orig(desync)
	local opts_fake = ps_opts_fake(desync, false)

	local fooling_ready = ps_has_fooling(desync.arg)
	local use_fakes = (fake_mode ~= nil and fake_mode ~= "none")
	local extra_blobs = ps_load_blob_list(desync, desync.arg.fake_blobs)

	if (use_fakes or #extra_blobs > 0) and not fooling_ready and not desync.arg.allow_unfooled then
		ps_dlog("packet-shuffle: fake decoys skipped because no TCP fooling is configured")
		use_fakes = false
		extra_blobs = {}
	end

	local fakepat = "\x00"
	if use_fakes and desync.arg.pattern then
		if desync.arg.optional and not blob_exist(desync, desync.arg.pattern) then
			ps_dlog("packet-shuffle: pattern '" .. desync.arg.pattern .. "' not found, using zero pattern")
		else
			fakepat = blob(desync, desync.arg.pattern)
		end
	end

	local function make_fake_for_seg(seg)
		if fake_host_range then
			local hlen = fake_host_range[2] - fake_host_range[1] + 1
			local fhost = genhost(hlen, desync.arg.host)
			return fhost, fake_host_range[1] - 1
		end
		return pattern(fakepat, seg.start, #seg.part), seg.seq
	end

	local function send_real_seg(seg)
		local payload = seg.part
		local seq = seg.seq
		local ovl = 0
		if seg.idx == 1 then
			payload, seq, ovl = ps_prepare_seqovl(desync, seg)
		end
		if b_debug then
			ps_dlog("packet-shuffle: real seg #" .. seg.idx .. " " .. (seg.start - 1) .. "-" .. (seg.stop - 1) .. " len=" .. #payload .. " seqovl=" .. ovl .. " : " .. hexdump_dlog(payload))
		end
		return rawsend_payload_segmented(desync, payload, seq, opts_orig)
	end

	local function send_fake_seg(seg)
		local fdata, fseq = make_fake_for_seg(seg)
		if b_debug then
			ps_dlog("packet-shuffle: fake seg #" .. seg.idx .. " seq=" .. fseq .. " len=" .. #fdata .. " : " .. hexdump_dlog(fdata))
		end
		return rawsend_payload_segmented(desync, fdata, fseq, opts_fake)
	end

	local function send_extra_blob(entry)
		if b_debug then
			ps_dlog("packet-shuffle: fake blob '" .. entry.name .. "' len=" .. #entry.data)
		end
		return rawsend_payload_segmented(desync, entry.data, 0, opts_fake)
	end

	-- Build unified transmission schedule
	local schedule = {}

	if use_fakes and fake_mode == "random" then
		for _, idx in ipairs(perm) do
			table.insert(schedule, {kind = "real", seg = segs[idx]})
		end
		local fake_n = tonumber(desync.arg.fakes) or #segs
		for k = 1, fake_n do
			local target_seg = segs[((k - 1) % #segs) + 1]
			local insert_pos = math.random(1, #schedule + 1)
			table.insert(schedule, insert_pos, {kind = "fake", seg = target_seg})
		end
	elseif use_fakes and fake_mode == "sandwich" then
		for _, idx in ipairs(perm) do
			local seg = segs[idx]
			table.insert(schedule, {kind = "fake", seg = seg})
			table.insert(schedule, {kind = "real", seg = seg})
			table.insert(schedule, {kind = "fake", seg = seg})
		end
	elseif use_fakes and fake_mode == "prefix" then
		for _, idx in ipairs(perm) do
			table.insert(schedule, {kind = "fake", seg = segs[idx]})
		end
		for _, idx in ipairs(perm) do
			table.insert(schedule, {kind = "real", seg = segs[idx]})
		end
	elseif use_fakes and fake_mode == "interleave" then
		for i, idx in ipairs(perm) do
			local seg = segs[idx]
			table.insert(schedule, {kind = "fake", seg = seg})
			table.insert(schedule, {kind = "real", seg = seg})
			if i == #perm and not desync.arg.notrailfake then
				table.insert(schedule, {kind = "fake", seg = seg})
			end
		end
	elseif not use_fakes then
		for _, idx in ipairs(perm) do
			table.insert(schedule, {kind = "real", seg = segs[idx]})
		end
	else
		error("packet-shuffle: bad fake_mode '" .. tostring(fake_mode) .. "'")
	end

	-- Mix full decoy blobs into random slots across the schedule
	if #extra_blobs > 0 then
		local blob_count = tonumber(desync.arg.fake_count) or #extra_blobs
		local bperm = ps_shuffle_indices(#extra_blobs, "shuffle")
		for k = 1, blob_count do
			local entry = extra_blobs[bperm[((k - 1) % #extra_blobs) + 1]]
			local insert_pos = math.random(1, #schedule + 1)
			table.insert(schedule, insert_pos, {kind = "blob", entry = entry})
		end
	end

	for _, action in ipairs(schedule) do
		local ok
		if action.kind == "real" then
			ok = send_real_seg(action.seg)
		elseif action.kind == "fake" then
			ok = send_fake_seg(action.seg)
		elseif action.kind == "blob" then
			ok = send_extra_blob(action.entry)
		end
		if not ok then
			return VERDICT_PASS
		end
	end

	replay_drop_set(desync)
	return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
end

-- TCP multi-segment packet shuffling with optional fake decoy interleaving
-- standard args : direction, payload, fooling, ip_id, rawsend, reconstruct. FOOLING AND REPEATS APPLIED ONLY TO FAKES.
-- arg : pos=<posmarker list> . base split markers (default: "2,midsld")
-- arg : chunks=N . minimum number of segments to slice payload into
-- arg : jitter=N . random +/-N byte shift on resolved split positions
-- arg : order=shuffle_nofirst|shuffle|evenodd|outside_in|reverse . segment order (default: "shuffle_nofirst")
-- arg : fake_mode=none|interleave|sandwich|prefix|random . decoy interleaving mode (default: "none")
-- arg : fakes=N . number of matching fake segments in fake_mode=random
-- arg : pattern=<blob> . pattern for matching-range fake segments (default: 0x00)
-- arg : fake_blobs=<b1,b2,...> . comma-separated full decoy blobs to mix into schedule
-- arg : fake_count=N . count of full decoy blobs to interleave (default: count of fake_blobs)
-- arg : tls_mod=<list> . tls mods applied to fake_blobs
-- arg : seqovl=N . pre-window overlap size for segment 1
-- arg : seqovl_pattern=<blob> . pattern for seqovl bytes
-- arg : blob=<blob> . override payload data
-- arg : optional . skip missing optional blobs
-- arg : notrailfake . omit trailing fake in interleave mode
-- arg : nodrop . do not drop original packet
function multishuffle(ctx, desync)
	if not desync.dis.tcp then
		if not desync.dis.icmp then instance_cutoff_shim(ctx, desync) end
		return
	end
	direction_cutoff_opposite(ctx, desync)
	if desync.arg.optional and desync.arg.blob and not blob_exist(desync, desync.arg.blob) then
		ps_dlog("multishuffle: blob '" .. desync.arg.blob .. "' not found, skipped")
		return
	end
	local data = blob_or_def(desync, desync.arg.blob) or desync.reasm_data or desync.dis.payload
	if #data > 0 and direction_check(desync) and payload_check(desync) then
		if replay_first(desync) then
			local pos = ps_build_split_positions(data, desync.l7payload, desync.arg)
			if #pos > 0 then
				if b_debug then
					ps_dlog("multishuffle: resolved split pos: " .. table.concat(zero_based_pos(pos), " "))
				end
				local segs = ps_build_segments(data, pos)
				local fake_mode = desync.arg.fake_mode
				if not fake_mode then
					if desync.arg.pattern then
						fake_mode = "interleave"
					else
						fake_mode = "none"
					end
				end
				return ps_send_tcp_shuffled(desync, data, segs, fake_mode, nil)
			else
				ps_dlog("multishuffle: payload too short to split (len=" .. #data .. ")")
			end
		else
			ps_dlog("multishuffle: not acting on further replay pieces")
		end
		if replay_drop(desync) then
			return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
		end
	end
end

-- Host/SNI-targeted TCP segment shuffling with fake hostname decoys
-- standard args : direction, payload, fooling, ip_id, rawsend, reconstruct. FOOLING AND REPEATS APPLIED ONLY TO FAKES.
-- arg : host=<str> . fake hostname template for genhost (e.g. "www.google.com")
-- arg : host_slices=N . number of pieces to cut the hostname into (default: 3)
-- arg : order=shuffle_nofirst|shuffle|evenodd|outside_in|reverse . segment order (default: "shuffle_nofirst")
-- arg : fake_mode=none|interleave|sandwich|prefix|random . fake host decoy mode (default: "interleave" if fooling present)
-- arg : noaftersplit . do not split the after-host tail into 2 segments
-- arg : nofallback . do not fall back to multishuffle if host range cannot be resolved
-- arg : seqovl=N / seqovl_pattern=<blob> . pre-window overlap on segment 1
-- arg : blob=<blob> / optional / nodrop
function hostshuffle(ctx, desync)
	if not desync.dis.tcp then
		if not desync.dis.icmp then instance_cutoff_shim(ctx, desync) end
		return
	end
	direction_cutoff_opposite(ctx, desync)
	if desync.arg.optional and desync.arg.blob and not blob_exist(desync, desync.arg.blob) then
		ps_dlog("hostshuffle: blob '" .. desync.arg.blob .. "' not found, skipped")
		return
	end
	local data = blob_or_def(desync, desync.arg.blob) or desync.reasm_data or desync.dis.payload
	if #data > 0 and direction_check(desync) and payload_check(desync) then
		if replay_first(desync) then
			local hpos = resolve_range(data, desync.l7payload, "host,endhost-1", true)
			if not hpos then
				ps_dlog("hostshuffle: host range cannot be resolved")
				if not desync.arg.nofallback then
					return multishuffle(ctx, desync)
				end
				return
			end

			if b_debug then
				ps_dlog("hostshuffle: resolved host range: " .. table.concat(zero_based_pos(hpos), " "))
			end

			local split_pos = {}
			if hpos[1] > 1 then
				table.insert(split_pos, hpos[1])
			end

			local host_len = hpos[2] - hpos[1] + 1
			local slices = tonumber(desync.arg.host_slices) or 3
			if slices < 1 then slices = 1 end
			if slices > host_len then slices = host_len end

			if slices >= 2 and host_len >= 2 then
				local step = host_len / slices
				for k = 1, slices - 1 do
					local base = hpos[1] + math.floor(step * k)
					local jitter = math.random(-1, 1)
					local cut = base + jitter
					if cut <= hpos[1] then cut = hpos[1] + 1 end
					if cut > hpos[2] then cut = hpos[2] end
					table.insert(split_pos, cut)
				end
			end

			if hpos[2] < #data then
				table.insert(split_pos, hpos[2] + 1)
				local after_len = #data - hpos[2]
				if not desync.arg.noaftersplit and after_len >= 4 then
					local after_lo = hpos[2] + 2
					local after_hi = #data
					local after_cut = (after_lo == after_hi) and after_lo or math.random(after_lo, after_hi)
					table.insert(split_pos, after_cut)
				end
			end

			split_pos = ps_dedup_sort_positions(split_pos, #data)
			if #split_pos > 0 then
				local segs = ps_build_segments(data, split_pos)
				local fake_mode = desync.arg.fake_mode or (ps_has_fooling(desync.arg) and "interleave" or "none")
				return ps_send_tcp_shuffled(desync, data, segs, fake_mode, hpos)
			else
				ps_dlog("hostshuffle: no valid split positions")
			end
		else
			ps_dlog("hostshuffle: not acting on further replay pieces")
		end
		if replay_drop(desync) then
			return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
		end
	end
end

-- UDP/QUIC/Discord shuffled decoy burst with optional random zero-padding
-- standard args : direction, payload, fooling, ip_id, rawsend, reconstruct, ipfrag
-- arg : blobs=<b1,b2,...> . comma-separated pool of fake UDP decoy blobs
-- arg : blob=<b1> . single decoy blob fallback if blobs is not set
-- arg : fakes=N . total number of fake decoy packets in burst (default: repeats or 4)
-- arg : real_pos=middle|random|last|first . where to place real packet in burst (default: "middle")
-- arg : real_repeats=N . number of times to send real packet inside burst (default: 1)
-- arg : pad_min=N / pad_max=N . append random N bytes in [pad_min, pad_max] to real packet (default: 0)
-- arg : min=N / max=N . payload size bounds for applying padding
-- arg : pad_pattern=<blob> . fill pattern for padding (default: 0x00, QUIC PADDING-safe)
-- arg : optional . skip missing blobs
-- arg : nodrop . do not drop original packet
function udp_shuffle(ctx, desync)
	if not desync.dis.udp then
		if not desync.dis.icmp then instance_cutoff_shim(ctx, desync) end
		return
	end
	direction_cutoff_opposite(ctx, desync)
	if direction_check(desync) and payload_check(desync) then
		if not replay_first(desync) then
			ps_dlog("udp_shuffle: not acting on further replay pieces")
			return
		end

		local blob_spec = desync.arg.blobs or desync.arg.blob
		local decoy_pool = ps_load_blob_list(desync, blob_spec)
		local fake_count = tonumber(desync.arg.fakes) or tonumber(desync.arg.repeats) or (#decoy_pool > 0 and 4 or 0)
		local real_repeats = tonumber(desync.arg.real_repeats) or 1
		if real_repeats < 1 then real_repeats = 1 end

		-- Prepare real UDP payload with optional random padding
		local real_payload = desync.dis.payload
		local pad_min = tonumber(desync.arg.pad_min) or 0
		local pad_max = tonumber(desync.arg.pad_max) or pad_min
		if pad_max < pad_min then pad_max = pad_min end
		if pad_max > 0 then
			local plen = #real_payload
			local min_ok = (not desync.arg.min) or (plen >= tonumber(desync.arg.min))
			local max_ok = (not desync.arg.max) or (plen <= tonumber(desync.arg.max))
			if min_ok and max_ok then
				local pad_len = (pad_min == pad_max) and pad_min or math.random(pad_min, pad_max)
				if pad_len > 0 then
					local pat = "\x00"
					if desync.arg.pad_pattern then
						if not (desync.arg.optional and not blob_exist(desync, desync.arg.pad_pattern)) then
							pat = blob(desync, desync.arg.pad_pattern)
						end
					end
					real_payload = real_payload .. pattern(pat, 1, pad_len)
					if b_debug then
						ps_dlog("udp_shuffle: padded real payload " .. plen .. " => " .. #real_payload)
					end
				end
			end
		end

		local opts_orig = ps_opts_orig(desync)
		local opts_fake = ps_opts_fake(desync, true)

		local decoys = {}
		if #decoy_pool > 0 and fake_count > 0 then
			local pool_order = ps_shuffle_indices(#decoy_pool, "shuffle")
			for i = 1, fake_count do
				local idx = pool_order[((i - 1) % #decoy_pool) + 1]
				table.insert(decoys, decoy_pool[idx])
			end
			-- Shuffle final decoy burst sequence
			local burst_order = ps_shuffle_indices(#decoys, "shuffle")
			local shuffled_decoys = {}
			for _, idx in ipairs(burst_order) do
				table.insert(shuffled_decoys, decoys[idx])
			end
			decoys = shuffled_decoys
		end

		local schedule = {}
		for _, entry in ipairs(decoys) do
			table.insert(schedule, {kind = "fake", entry = entry})
		end

		local real_pos = desync.arg.real_pos or "middle"
		for r = 1, real_repeats do
			local pos_idx
			if real_pos == "first" then
				pos_idx = r
			elseif real_pos == "last" then
				pos_idx = #schedule + 1
			elseif real_pos == "middle" then
				pos_idx = math.floor(#schedule / 2) + 1
			elseif real_pos == "random" then
				pos_idx = math.random(1, #schedule + 1)
			else
				error("udp_shuffle: bad real_pos '" .. tostring(real_pos) .. "'")
			end
			table.insert(schedule, pos_idx, {kind = "real"})
		end

		for _, action in ipairs(schedule) do
			local ok
			if action.kind == "real" then
				if b_debug then
					ps_dlog("udp_shuffle: sending real len=" .. #real_payload)
				end
				ok = rawsend_payload_segmented(desync, real_payload, nil, opts_orig)
			else
				if b_debug then
					ps_dlog("udp_shuffle: sending fake '" .. action.entry.name .. "' len=" .. #action.entry.data)
				end
				ok = rawsend_payload_segmented(desync, action.entry.data, nil, opts_fake)
			end
			if not ok then
				return VERDICT_PASS
			end
		end

		return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
	end
end

-- Export pure helpers for unit testing
_G.__packet_shuffle_internal = {
	has_fooling = ps_has_fooling,
	dedup_sort_positions = ps_dedup_sort_positions,
	split_csv = ps_split_csv,
	build_split_positions = ps_build_split_positions,
	build_segments = ps_build_segments,
	shuffle_indices = ps_shuffle_indices,
}
