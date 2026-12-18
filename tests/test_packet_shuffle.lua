-- Automated test suite for lua/packet-shuffle.lua running on LuaJIT 2.1
-- Mocks winws2.exe C primitives and loads real blobs.lua, zapret-lib.lua,
-- zapret-antidpi.lua, and packet-shuffle.lua.

local bit = require("bit")

-- Mock zapret2 C globals & constants
NFQWS2_COMPAT_VER = 6
VERDICT_PASS = 0
VERDICT_MODIFY = 1
VERDICT_DROP = 2
VERDICT_MASK = 3
VERDICT_PRESERVE_NEXT = 4

TH_FIN = 0x01
TH_SYN = 0x02
TH_RST = 0x04
TH_PUSH = 0x08
TH_ACK = 0x10
TH_URG = 0x20
TH_ECE = 0x40
TH_CWR = 0x80

TCP_KIND_NOOP = 1
TCP_KIND_SCALE = 3
TCP_KIND_TS = 8
TCP_KIND_MD5 = 19
TCP_KIND_AO = 29

IP_BASE_LEN = 20
IP6_BASE_LEN = 40
IPPROTO_HOPOPTS = 0
IPPROTO_ROUTING = 43
IPPROTO_DSTOPTS = 60
IPPROTO_AH = 51

b_debug = false
local logs = {}
function DLOG(msg)
	table.insert(logs, tostring(msg))
end

function bitand(a, b) return bit.band(a, b) end
function bitor(a, b) return bit.bor(a, b) end
function bitxor(a, b) return bit.bxor(a, b) end
function bitnot(a) return bit.bnot(a) end
function bitrshift(a, n) return bit.rshift(a, n) end
function bitlshift(a, n) return bit.lshift(a, n) end
function divint(a, b) return math.floor(a / b) end
function u32add(a, b) return (a + b) % 4294967296 end

function u8(s, off)
	return string.byte(s, off or 1)
end

function u16(s, off)
	off = off or 1
	local b1, b2 = string.byte(s, off, off + 1)
	return b1 * 256 + b2
end

function u32(s, off)
	off = off or 1
	local b1, b2, b3, b4 = string.byte(s, off, off + 3)
	return ((b1 * 256 + b2) * 256 + b3) * 256 + b4
end

function bu32(v)
	v = v % 4294967296
	local b4 = v % 256; v = math.floor(v / 256)
	local b3 = v % 256; v = math.floor(v / 256)
	local b2 = v % 256; v = math.floor(v / 256)
	local b1 = v % 256
	return string.char(b1, b2, b3, b4)
end

function bu8(v)
	return string.char(v % 256)
end

function parse_hex(h)
	if #h % 2 ~= 0 then return nil end
	local out = {}
	for i = 1, #h, 2 do
		local n = tonumber(string.sub(h, i, i + 1), 16)
		if not n then return nil end
		table.insert(out, string.char(n))
	end
	return table.concat(out)
end

function brandom(n)
	local out = {}
	for i = 1, n do
		table.insert(out, string.char(math.random(0, 255)))
	end
	return table.concat(out)
end

function getpid() return 12345 end
function gettid() return 67890 end
function clock_gettime() return 1700000000 end

function tls_mod(blob_data, modlist, payload)
	-- Minimal mock returning slightly tagged blob for TLS ClientHello
	if #blob_data > 5 and string.byte(blob_data, 1) == 0x16 then
		return blob_data
	end
	return nil
end

local cutoff_calls = {}
function instance_cutoff(ctx, dir)
	table.insert(cutoff_calls, {ctx = ctx, dir = dir})
end

-- Helper to locate host/SNI in HTTP or TLS ClientHello payloads
local function find_host_span(data, l7payload)
	if l7payload == "http_req" then
		local s, e = string.find(data, "Host:%s*([^\r\n]+)")
		if s then
			local hs, he = string.find(data, "[^%s\r\n]+", s + 5)
			if hs and he then return hs, he end
		end
	elseif l7payload == "tls_client_hello" then
		-- Parse SNI extension (0x00 0x00) inside TLS ClientHello
		-- Search for known ASCII hostname pattern inside SNI (type 0x00 + 2-byte len)
		for i = 44, #data - 6 do
			if string.byte(data, i) == 0x00 then
				local hlen = string.byte(data, i + 1) * 256 + string.byte(data, i + 2)
				if hlen >= 4 and hlen <= 253 and i + 2 + hlen <= #data then
					local cand = string.sub(data, i + 3, i + 2 + hlen)
					if cand:match("^[%w%-]+%.[%w%.%-]+$") then
						return i + 3, i + 2 + hlen
					end
				end
			end
		end
	end
	return nil, nil
end

function resolve_pos(data, l7payload, marker)
	if not marker or #marker == 0 then return nil end
	local n = tonumber(marker)
	if n then
		if n < 0 then
			local p = #data + 1 + n
			return (p >= 1 and p <= #data) and p or nil
		else
			local p = n + 1
			return (p >= 1 and p <= #data) and p or nil
		end
	end

	local base_name, sign, offset_str = string.match(marker, "^([a-z0-9_]+)([%+%-]?)(%d*)$")
	local delta = 0
	if sign == "+" and #offset_str > 0 then delta = tonumber(offset_str)
	elseif sign == "-" and #offset_str > 0 then delta = -tonumber(offset_str) end

	local hs, he = find_host_span(data, l7payload)
	if not hs then return nil end
	local host = string.sub(data, hs, he)
	local sld_start = hs
	local first_dot = string.find(host, ".", 1, true)
	local last_dot = host:match(".*()%.")
	if first_dot and last_dot and first_dot < last_dot then
		sld_start = hs + first_dot
	end
	local sld_end = last_dot and (hs + last_dot - 2) or he
	local midsld = math.floor((sld_start + sld_end) / 2)

	local base
	if base_name == "host" then base = hs
	elseif base_name == "endhost" then base = he + 1
	elseif base_name == "sld" then base = sld_start
	elseif base_name == "endsld" then base = sld_end + 1
	elseif base_name == "midsld" then base = midsld
	else return nil end

	local res = base + delta
	if res < 1 or res > #data then return nil end
	return res
end

function resolve_multi_pos(data, l7payload, spos)
	local out = {}
	local seen = {}
	for token in string.gmatch(spos, "[^,]+") do
		local p = resolve_pos(data, l7payload, token)
		if p and not seen[p] then
			seen[p] = true
			table.insert(out, p)
		end
	end
	table.sort(out)
	return out
end

function resolve_range(data, l7payload, rspec, strict)
	local parts = {}
	for token in string.gmatch(rspec, "[^,]+") do
		table.insert(parts, token)
	end
	if #parts < 2 then return nil end
	local p1 = resolve_pos(data, l7payload, parts[1])
	local p2 = resolve_pos(data, l7payload, parts[2])
	if not p1 or not p2 or p1 > p2 then return nil end
	return {p1, p2}
end

-- Packet capture sink
local sent_packets = {}
local rawsend_fail_next = false

function rawsend_dissect(dis, rawsend_opt, reconstruct_opt)
	if rawsend_fail_next then
		rawsend_fail_next = false
		return false
	end
	table.insert(sent_packets, {
		dis = deepcopy(dis),
		rawsend = deepcopy(rawsend_opt or {}),
		reconstruct = deepcopy(reconstruct_opt or {})
	})
	return true
end

-- Load real project Lua modules
dofile("lua/blobs.lua")
dofile("lua/zapret-lib.lua")
dofile("lua/zapret-antidpi.lua")
dofile("lua/packet-shuffle.lua")

-- Provide built-in zapret2 fake_default_tls global for testing
fake_default_tls = tls_google

-- Test helpers
local passed = 0
local failed = 0

local function assert_true(cond, msg)
	if not cond then
		failed = failed + 1
		error("ASSERT FAILED: " .. tostring(msg), 2)
	end
end

local function assert_eq(actual, expected, msg)
	if actual ~= expected then
		failed = failed + 1
		error(string.format("ASSERT EQ FAILED (%s): got=%s expected=%s", tostring(msg), tostring(actual), tostring(expected)), 2)
	end
end

local function run_test(name, fn)
	sent_packets = {}
	cutoff_calls = {}
	logs = {}
	local ok, err = pcall(fn)
	if ok then
		passed = passed + 1
		print("[PASS] " .. name)
	else
		failed = failed + 1
		print("[FAIL] " .. name .. " -> " .. tostring(err))
	end
end

local BASE_SEQ = 100000
local BASE_ACK = 500000
local BASE_TS = 2000000
local BASE_TTL = 64

local function make_tcp_desync(payload, l7payload, arg, extra)
	extra = extra or {}
	local ts_data = bu32(BASE_TS) .. bu32(1000000)
	local d = {
		outgoing = (extra.outgoing == nil) and true or extra.outgoing,
		l7payload = l7payload,
		tcp_mss = extra.tcp_mss or 1460,
		func_instance = extra.func_instance or "multishuffle_1",
		replay = extra.replay,
		replay_piece = extra.replay_piece,
		replay_piece_last = extra.replay_piece_last,
		reasm_data = extra.reasm_data or payload,
		track = extra.track or {lua_state = {}, incoming_ttl = 54},
		arg = arg or {},
		dis = {
			ip = {ip_ttl = BASE_TTL, ip_id = 42, ip_len = 40 + #payload},
			tcp = {
				th_seq = BASE_SEQ,
				th_ack = BASE_ACK,
				th_flags = TH_ACK + TH_PUSH,
				th_win = 65535,
				th_urp = 0,
				options = {
					{kind = TCP_KIND_NOOP, data = ""},
					{kind = TCP_KIND_TS, data = ts_data}
				}
			},
			payload = payload
		}
	}
	return d
end

local function make_udp_desync(payload, l7payload, arg, extra)
	extra = extra or {}
	return {
		outgoing = (extra.outgoing == nil) and true or extra.outgoing,
		l7payload = l7payload,
		func_instance = extra.func_instance or "udp_shuffle_1",
		track = extra.track or {lua_state = {}, incoming_ttl = 54},
		arg = arg or {},
		dis = {
			ip = {ip_ttl = BASE_TTL, ip_id = 100},
			udp = {uh_sport = 51234, uh_dport = 443},
			payload = payload
		}
	}
end

-- Check if a sent TCP packet has fooling applied (so a real server would discard it)
local function is_fooled_tcp(pkt)
	if pkt.reconstruct and pkt.reconstruct.badsum then return true end
	if pkt.dis.ip and pkt.dis.ip.ip_ttl ~= BASE_TTL then return true end
	if pkt.dis.tcp.th_ack ~= BASE_ACK then return true end
	local ts_idx = find_tcp_option(pkt.dis.tcp.options, TCP_KIND_TS)
	if ts_idx then
		local ts_val = u32(pkt.dis.tcp.options[ts_idx].data)
		if ts_val ~= BASE_TS then return true end
	end
	if find_tcp_option(pkt.dis.tcp.options, TCP_KIND_MD5) then return true end
	-- Check huge negative seq jump (e.g. tcp_seq=-10000) vs reasonable seqovl (<2000)
	local rel_seq = pkt.dis.tcp.th_seq - BASE_SEQ
	if rel_seq < -2000 or rel_seq > 100000 then return true end
	return false
end

-- Simulate destination OS TCP reassembly for non-fooled packets
local function reassemble_tcp(pkts, expected_len)
	local buf = {}
	local real_pkts = {}
	local fake_pkts = {}
	for _, pkt in ipairs(pkts) do
		if is_fooled_tcp(pkt) then
			table.insert(fake_pkts, pkt)
		else
			table.insert(real_pkts, pkt)
			local rel_seq = pkt.dis.tcp.th_seq - BASE_SEQ
			local p = pkt.dis.payload
			for i = 1, #p do
				local stream_idx = rel_seq + i -- 1-based byte offset in stream
				if stream_idx >= 1 then
					-- Bytes before RCV.NXT (stream_idx < 1, from seqovl) are trimmed by receiver TCP
					assert_true(buf[stream_idx] == nil, "Duplicate/overlapping real byte at offset " .. stream_idx)
					buf[stream_idx] = string.sub(p, i, i)
				end
			end
		end
	end
	local out = {}
	for i = 1, expected_len do
		assert_true(buf[i] ~= nil, "Missing byte at offset " .. i .. " during TCP reassembly")
		out[i] = buf[i]
	end
	return table.concat(out), real_pkts, fake_pkts
end

-- Sample payloads
local SAMPLE_TLS = tls_google
local SAMPLE_HTTP = "GET /watch?v=dQw4w9WgXcQ HTTP/1.1\r\nHost: www.youtube.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n"
local SAMPLE_QUIC = quic_google
local SAMPLE_BIN = string.rep("\xAB\xCD\xEF\x01\x23\x45\x67\x89", 20)

-- ============================================================
-- TEST CASES
-- ============================================================

run_test("Idempotent double-load of packet-shuffle.lua", function()
	assert_true(type(multishuffle) == "function", "multishuffle loaded")
	assert_true(type(hostshuffle) == "function", "hostshuffle loaded")
	assert_true(type(udp_shuffle) == "function", "udp_shuffle loaded")
	local orig_fn = multishuffle
	dofile("lua/packet-shuffle.lua")
	assert_eq(multishuffle, orig_fn, "second dofile is a no-op")
end)

run_test("multishuffle: lossless TCP reassembly across all order modes (50 seeds each)", function()
	local modes = {"shuffle_nofirst", "shuffle", "evenodd", "outside_in", "reverse"}
	for _, mode in ipairs(modes) do
		for seed = 1, 50 do
			math.randomseed(seed * 997 + #mode)
			sent_packets = {}
			local d = make_tcp_desync(SAMPLE_TLS, "tls_client_hello", {
				pos = "1,sld+1,midsld+1,endhost-2",
				chunks = "5",
				jitter = "2",
				order = mode,
				ip_id = "zero"
			})
			local verdict = multishuffle(nil, d)
			assert_eq(verdict, VERDICT_DROP, "returns VERDICT_DROP in mode " .. mode)
			local reasm, reals, fakes = reassemble_tcp(sent_packets, #SAMPLE_TLS)
			assert_eq(reasm, SAMPLE_TLS, "exact reassembly for mode " .. mode .. " seed " .. seed)
			assert_eq(#fakes, 0, "no fake packets without fake_mode")
			assert_true(#reals >= 5, "at least 5 real segments produced")

			-- Check ordering invariants
			local seqs = {}
			for _, p in ipairs(reals) do table.insert(seqs, p.dis.tcp.th_seq) end
			local strictly_asc = true
			for i = 2, #seqs do
				if seqs[i] <= seqs[i - 1] then strictly_asc = false end
			end
			assert_true(not strictly_asc, "segments never sent strictly ascending in mode " .. mode)
			if mode == "shuffle_nofirst" or mode == "evenodd" or mode == "outside_in" or mode == "reverse" then
				assert_true(seqs[1] > BASE_SEQ, "segment 1 is never sent first in mode " .. mode)
			end
		end
	end
end)

run_test("multishuffle: jitter actually produces varied split positions across seeds", function()
	local seen_seq_patterns = {}
	local unique_count = 0
	for seed = 1, 30 do
		math.randomseed(seed * 1337)
		sent_packets = {}
		local d = make_tcp_desync(SAMPLE_TLS, "tls_client_hello", {
			pos = "1,sld+1,midsld",
			chunks = "5",
			jitter = "2",
			order = "shuffle_nofirst",
			ip_id = "zero"
		})
		multishuffle(nil, d)
		local reasm, reals = reassemble_tcp(sent_packets, #SAMPLE_TLS)
		assert_eq(reasm, SAMPLE_TLS, "lossless with jitter")
		local key_parts = {}
		for _, p in ipairs(reals) do
			table.insert(key_parts, tostring(p.dis.tcp.th_seq - BASE_SEQ) .. ":" .. tostring(#p.dis.payload))
		end
		local key = table.concat(key_parts, "|")
		if not seen_seq_patterns[key] then
			seen_seq_patterns[key] = true
			unique_count = unique_count + 1
		end
	end
	assert_true(unique_count >= 15, "high diversity of shuffled segment schedules (got " .. unique_count .. ")")
end)

run_test("multishuffle: fake_mode interleave/sandwich/prefix/random with tcp_ts fooling isolation", function()
	for _, fmode in ipairs({"interleave", "sandwich", "prefix", "random"}) do
		math.randomseed(42 + #fmode)
		sent_packets = {}
		local d = make_tcp_desync(SAMPLE_TLS, "tls_client_hello", {
			pos = "1,sld+1,midsld",
			chunks = "4",
			order = "shuffle_nofirst",
			fake_mode = fmode,
			fakes = "4",
			pattern = "tls_google2",
			fake_blobs = "stun2,tls_google2",
			tcp_ts = "-600000",
			ip_id = "zero",
			repeats = "3"
		})
		local verdict = multishuffle(nil, d)
		assert_eq(verdict, VERDICT_DROP, "verdict drop for fake_mode=" .. fmode)
		local reasm, reals, fakes = reassemble_tcp(sent_packets, #SAMPLE_TLS)
		assert_eq(reasm, SAMPLE_TLS, "exact reassembly with fake_mode=" .. fmode)
		assert_true(#reals >= 4, "4+ real segments for " .. fmode)
		assert_true(#fakes >= 6, "fakes + fake_blobs injected for " .. fmode)

		for _, rp in ipairs(reals) do
			assert_eq(rp.rawsend.repeats, nil, "real segment must NOT have repeats")
			assert_eq(rp.dis.ip.ip_id, 0, "ip_id=zero applied to real segment")
		end
		for _, fp in ipairs(fakes) do
			assert_eq(fp.rawsend.repeats, "3", "fake segment receives repeats=3")
		end
	end
end)

run_test("multishuffle: badseq/badack fooling isolation (SHUFFLE BADSEQ profile)", function()
	math.randomseed(2026)
	local d = make_tcp_desync(SAMPLE_TLS, "tls_client_hello", {
		pos = "1,sld+2,midsld+2,endhost-3",
		chunks = "5",
		jitter = "1",
		order = "shuffle_nofirst",
		fake_mode = "interleave",
		pattern = "tls_sochi_park",
		tcp_seq = "-10000",
		tcp_ack = "-66000",
		ip_id = "zero",
		repeats = "2"
	})
	local verdict = multishuffle(nil, d)
	assert_eq(verdict, VERDICT_DROP, "returns VERDICT_DROP")
	local reasm, reals, fakes = reassemble_tcp(sent_packets, #SAMPLE_TLS)
	assert_eq(reasm, SAMPLE_TLS, "exact reassembly with badseq/badack fooling")
	assert_true(#fakes >= 5, "fake segments present")
	for _, fp in ipairs(fakes) do
		assert_eq(fp.dis.tcp.th_ack, u32add(BASE_ACK, -66000), "fake th_ack shifted by -66000")
	end
end)

run_test("multishuffle: safety guard refuses unfooled TCP fakes", function()
	local d = make_tcp_desync(SAMPLE_TLS, "tls_client_hello", {
		pos = "1,midsld",
		chunks = "4",
		order = "shuffle_nofirst",
		fake_mode = "interleave",
		pattern = "tls_google",
		fake_blobs = "stun2",
		ip_id = "zero"
	})
	local verdict = multishuffle(nil, d)
	assert_eq(verdict, VERDICT_DROP, "still sends real shuffled segments")
	local reasm, reals, fakes = reassemble_tcp(sent_packets, #SAMPLE_TLS)
	assert_eq(reasm, SAMPLE_TLS, "TCP stream not corrupted when fooling is omitted")
	assert_eq(#fakes, 0, "zero fake packets sent without fooling")
	assert_eq(#sent_packets, #reals, "only real segments sent")
end)

run_test("multishuffle: seqovl pre-window overlap on segment 1", function()
	math.randomseed(77)
	local d = make_tcp_desync(SAMPLE_TLS, "tls_client_hello", {
		pos = "1,sld+1,midsld+1,endhost-2",
		chunks = "5",
		order = "shuffle_nofirst",
		seqovl = "620",
		seqovl_pattern = "tls_google",
		fake_mode = "interleave",
		pattern = "tls_google2",
		tcp_ts = "-600000",
		ip_id = "zero",
		repeats = "2"
	})
	local verdict = multishuffle(nil, d)
	assert_eq(verdict, VERDICT_DROP, "returns VERDICT_DROP")
	local reasm, reals, fakes = reassemble_tcp(sent_packets, #SAMPLE_TLS)
	assert_eq(reasm, SAMPLE_TLS, "exact reassembly after trimming pre-window seqovl bytes")

	local found_seqovl = false
	for _, rp in ipairs(reals) do
		if rp.dis.tcp.th_seq == BASE_SEQ - 620 then
			found_seqovl = true
			assert_eq(string.sub(rp.dis.payload, 1, 620), pattern(tls_google, 1, 620), "seqovl prefix matches tls_google")
			assert_true(#rp.dis.payload > 620, "real segment 1 bytes follow seqovl prefix")
		end
	end
	assert_true(found_seqovl, "segment 1 carries 620-byte pre-window seqovl")
	assert_true(#fakes > 0, "decoys sent alongside seqovl")
end)

run_test("hostshuffle: TLS SNI and HTTP Host multi-fragment shuffling + fake hosts", function()
	for _, case in ipairs({
		{name = "TLS", data = SAMPLE_TLS, l7 = "tls_client_hello"},
		{name = "HTTP", data = SAMPLE_HTTP, l7 = "http_req"}
	}) do
		for seed = 1, 20 do
			math.randomseed(seed * 55)
			sent_packets = {}
			local d = make_tcp_desync(case.data, case.l7, {
				host = "www.google.com",
				host_slices = "3",
				order = "shuffle_nofirst",
				fake_mode = "interleave",
				tcp_ts = "-600000",
				ip_id = "zero",
				repeats = "3"
			})
			local verdict = hostshuffle(nil, d)
			assert_eq(verdict, VERDICT_DROP, "hostshuffle drop for " .. case.name)
			local reasm, reals, fakes = reassemble_tcp(sent_packets, #case.data)
			assert_eq(reasm, case.data, "lossless hostshuffle reassembly for " .. case.name)
			assert_true(#reals >= 5, "split into before_host + 3 host slices + after_host for " .. case.name)
			assert_true(#fakes >= 5, "fake host decoys sent for " .. case.name)

			local hs, he = find_host_span(case.data, case.l7)
			local expected_hlen = he - hs + 1
			for _, fp in ipairs(fakes) do
				assert_eq(fp.dis.tcp.th_seq, BASE_SEQ + hs - 1, "fake host at exact host seq offset")
				assert_eq(#fp.dis.payload, expected_hlen, "fake host matches real host length")
			end
		end
	end
end)

run_test("hostshuffle: fallback to multishuffle on unknown payload & nofallback", function()
	math.randomseed(12)
	local d = make_tcp_desync(SAMPLE_BIN, "unknown", {
		host = "www.google.com",
		chunks = "4",
		payload = "all",
		ip_id = "zero"
	})
	local verdict = hostshuffle(nil, d)
	assert_eq(verdict, VERDICT_DROP, "fallback to multishuffle drops original")
	local reasm, reals = reassemble_tcp(sent_packets, #SAMPLE_BIN)
	assert_eq(reasm, SAMPLE_BIN, "fallback reassembles losslessly")
	assert_true(#reals >= 4, "fallback slices unknown payload into 4+ segments")

	sent_packets = {}
	local d2 = make_tcp_desync(SAMPLE_BIN, "unknown", {
		host = "www.google.com",
		nofallback = "",
		payload = "all"
	})
	local verdict2 = hostshuffle(nil, d2)
	assert_eq(verdict2, nil, "nofallback returns nil")
	assert_eq(#sent_packets, 0, "nofallback sends nothing")
end)

run_test("udp_shuffle: heterogeneous decoy burst, real_pos modes, padding, and fooling isolation", function()
	for _, rpos in ipairs({"middle", "first", "last", "random"}) do
		math.randomseed(100 + #rpos)
		sent_packets = {}
		local d = make_udp_desync(SAMPLE_QUIC, "quic_initial", {
			blobs = "quic_google2,quic_google3,quic_4pda",
			fakes = "6",
			real_pos = rpos,
			pad_min = "16",
			pad_max = "48",
			min = "1100",
			max = "1300",
			ip_ttl = "3",
			ip_id = "zero"
		})
		local verdict = udp_shuffle(nil, d)
		assert_eq(verdict, VERDICT_DROP, "udp_shuffle returns VERDICT_DROP for real_pos=" .. rpos)
		assert_eq(#sent_packets, 7, "6 fakes + 1 real = 7 UDP packets")

		local real_idx = nil
		local decoy_count = 0
		for i, pkt in ipairs(sent_packets) do
			if pkt.dis.ip.ip_ttl == BASE_TTL then
				assert_eq(real_idx, nil, "only one real UDP packet")
				real_idx = i
				local plen = #pkt.dis.payload
				assert_true(plen >= #SAMPLE_QUIC + 16 and plen <= #SAMPLE_QUIC + 48, "QUIC padding within [16, 48]")
				assert_eq(string.sub(pkt.dis.payload, 1, #SAMPLE_QUIC), SAMPLE_QUIC, "original QUIC bytes untouched")
				local pad = string.sub(pkt.dis.payload, #SAMPLE_QUIC + 1)
				assert_eq(pad, string.rep("\0", #pad), "QUIC padding is strictly zero bytes")
			else
				assert_eq(pkt.dis.ip.ip_ttl, 3, "decoy receives ip_ttl=3 fooling")
				decoy_count = decoy_count + 1
			end
		end
		assert_eq(decoy_count, 6, "6 fooled decoys sent")
		assert_true(real_idx ~= nil, "real packet present")
		if rpos == "first" then assert_eq(real_idx, 1, "real_pos=first") end
		if rpos == "last" then assert_eq(real_idx, 7, "real_pos=last") end
		if rpos == "middle" then assert_eq(real_idx, 4, "real_pos=middle") end
	end
end)

run_test("Edge cases: tiny payloads, replay pieces, nodrop, optional blobs, ICMP non-cutoff", function()
	-- 1-byte TCP payload cannot be split -> passes untouched
	local d1 = make_tcp_desync("A", "unknown", {payload = "all", chunks = "4"})
	assert_eq(multishuffle(nil, d1), nil, "1-byte payload passes untouched")
	assert_eq(#sent_packets, 0, "no segments sent for 1-byte payload")

	-- 2-byte TCP payload -> splits into 2 and reverses
	sent_packets = {}
	local d2 = make_tcp_desync("AB", "unknown", {payload = "all", chunks = "4", order = "shuffle_nofirst"})
	assert_eq(multishuffle(nil, d2), VERDICT_DROP, "2-byte payload split and dropped")
	local reasm2, reals2 = reassemble_tcp(sent_packets, 2)
	assert_eq(reasm2, "AB", "2-byte reassembly")
	assert_eq(reals2[1].dis.payload, "B", "segment 2 sent first")
	assert_eq(reals2[2].dis.payload, "A", "segment 1 sent second")

	-- Replay multi-piece handling
	sent_packets = {}
	local shared_track = {lua_state = {}}
	local r1 = make_tcp_desync("Hello World!", "http_req", {
		pos = "2,5", order = "shuffle_nofirst", payload = "all"
	}, {replay = true, replay_piece = 1, replay_piece_last = false, track = shared_track, reasm_data = "Hello World! Part 2"})
	assert_eq(multishuffle(nil, r1), VERDICT_DROP, "replay piece 1 processed and dropped")
	local first_sent = #sent_packets
	assert_true(first_sent >= 2, "replay piece 1 sent reassembled shuffled segments")

	local r2 = make_tcp_desync(" Part 2", "http_req", {
		pos = "2,5", order = "shuffle_nofirst", payload = "all"
	}, {replay = true, replay_piece = 2, replay_piece_last = true, track = shared_track, reasm_data = "Hello World! Part 2"})
	assert_eq(multishuffle(nil, r2), VERDICT_DROP, "replay piece 2 dropped without re-sending")
	assert_eq(#sent_packets, first_sent, "replay piece 2 did not duplicate segments")

	-- nodrop returns VERDICT_PASS
	sent_packets = {}
	local dn = make_tcp_desync(SAMPLE_HTTP, "http_req", {pos = "1,host", nodrop = ""})
	assert_eq(multishuffle(nil, dn), VERDICT_PASS, "nodrop returns VERDICT_PASS")

	-- Optional missing blobs skipped cleanly
	sent_packets = {}
	local do1 = make_udp_desync(SAMPLE_QUIC, "quic_initial", {
		blobs = "nonexistent_blob,quic_google",
		optional = "",
		fakes = "3"
	})
	assert_eq(udp_shuffle(nil, do1), VERDICT_DROP, "optional missing blob skipped")
	assert_eq(#sent_packets, 4, "3 valid decoys + 1 real sent")

	-- ICMP packet does not trigger instance_cutoff
	cutoff_calls = {}
	local dicmp = {outgoing = true, dis = {icmp = {}}, arg = {}, track = {lua_state = {}}}
	multishuffle("ctx1", dicmp)
	udp_shuffle("ctx1", dicmp)
	hostshuffle("ctx1", dicmp)
	assert_eq(#cutoff_calls, 0, "ICMP does not cutoff TCP/UDP desync instances")

	-- Invalid args raise clear errors
	local ok_bad_order = pcall(function()
		local db = make_tcp_desync(SAMPLE_TLS, "tls_client_hello", {order = "invalid_mode"})
		multishuffle(nil, db)
	end)
	assert_true(not ok_bad_order, "bad order raises error")

	local ok_bad_rpos = pcall(function()
		local db = make_udp_desync(SAMPLE_QUIC, "quic_initial", {blob = "quic_google", real_pos = "nowhere"})
		udp_shuffle(nil, db)
	end)
	assert_true(not ok_bad_rpos, "bad real_pos raises error")
end)

print(string.format("\nSummary: %d passed, %d failed", passed, failed))
if failed > 0 then
	os.exit(1)
end
