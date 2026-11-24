local socket = require('cqueues.socket')

local snapshot = '/etc/knot-resolver/antizapret-asn-ranges.txt'
local mapping_socket = '/run/antizapret/asn-map.sock'
local ranges = {}
local version
local last_error = 0

local function refresh_ranges()
	local file = io.open(snapshot, 'r')
	if not file then return end
	local next_version = file:read('*l')
	if not next_version or next_version == version then
		file:close()
		return
	end
	local next_ranges = {}
	for line in file:lines() do
		local first, last = line:match('^(%d+) (%d+)$')
		if not first then
			file:close()
			return
		end
		next_ranges[#next_ranges + 1] = {tonumber(first), tonumber(last)}
	end
	file:close()
	ranges, version = next_ranges, next_version
end

local function matches_asn(address)
	local a, b, c, d = address:byte(1, 4)
	local value = ((a * 256 + b) * 256 + c) * 256 + d
	local low, high = 1, #ranges
	while low <= high do
		local middle = math.floor((low + high) / 2)
		local range = ranges[middle]
		if value < range[1] then
			high = middle - 1
		elseif value > range[2] then
			low = middle + 1
		else
			return true
		end
	end
	return false
end

local function allocate(addresses)
	local conn, result
	local ok, error_message = pcall(function()
		conn = assert(socket.connect({path = mapping_socket}))
		conn:settimeout(1)
		assert(conn:connect())
		local count = #addresses
		local header = string.char(math.floor(count / 256), count % 256)
		assert(conn:xwrite(header .. table.concat(addresses), 'bn'))
		result = assert(conn:xread(count * 4, 'b'))
	end)
	if conn then conn:close() end
	if ok and #result == #addresses * 4 then return result end
	return nil, ok and 'incomplete mapping response' or tostring(error_message)
end

local function fail_answer(packet, reason)
	local now = os.time()
	if now - last_error >= 30 then
		print('[antizapret-asn] ' .. reason)
		last_error = now
	end
	packet:clear_payload()
	packet:rcode(kres.rcode.SERVFAIL)
	packet:ad(false)
end

local function put_section(packet, section, records)
	if #records == 0 then return true end
	if not packet:begin(section) then return false end
	for _, rr in ipairs(records) do
		if rr.type ~= kres.type.RRSIG and rr.type ~= kres.type.OPT and rr.type ~= kres.type.TSIG then
			if not packet:put(rr.owner, rr.ttl, rr.class, rr.type, rr.rdata) then return false end
		end
	end
	return true
end

local function finish(state, req)
	if #ranges == 0 or state == kres.FAIL then return state end
	local packet = req.answer
	if packet == nil or packet:rcode() ~= kres.rcode.NOERROR then return state end
	local records = packet:section(kres.section.ANSWER)
	local addresses, selected, owners = {}, {}, {}
	for _, rr in ipairs(records) do
		if rr.type == kres.type.A and rr.class == kres.class.IN and #rr.rdata == 4 and matches_asn(rr.rdata) then
			addresses[#addresses + 1] = rr.rdata
			selected[#selected + 1] = rr
			owners[rr.owner] = true
		end
	end
	if #addresses == 0 then return state end
	local mapping, failure = allocate(addresses)
	if not mapping then
		fail_answer(packet, failure)
		return state
	end

	for index, rr in ipairs(selected) do
		rr.rdata = mapping:sub(index * 4 - 3, index * 4)
	end
	for _, rr in ipairs(records) do
		if rr.type == kres.type.A and owners[rr.owner] then
			rr.ttl = math.min(rr.ttl, 300)
		end
	end
	local authority = packet:section(kres.section.AUTHORITY)
	local additional = packet:section(kres.section.ADDITIONAL)
	if not packet:clear_payload()
		or not put_section(packet, kres.section.ANSWER, records)
		or not put_section(packet, kres.section.AUTHORITY, authority)
		or not put_section(packet, kres.section.ADDITIONAL, additional) then
		fail_answer(packet, 'could not rebuild DNS answer')
	end
	packet:ad(false)
	return state
end

refresh_ranges()
event.recurrent(2000, refresh_ranges)

return {layer = {finish = finish}}
