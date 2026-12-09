--[[
	A simple yet useful Wireshark Lua dissector for EAP-5G (Ref. 3GPP TS 24.502 V19.4.0)
	Copyright (C) 2026 Domenico Verde (verde@romars.tech)
]]

local proto = Proto("eap5g", "EAP-5G Protocol (TS 24.502)")
local F = proto.fields
local eap_type        = Field.new("eap.type")
local eap_code        = Field.new("eap.code")
local eap_vendor_id   = Field.new("eap.ext.vendor_id")
local eap_vendor_type = Field.new("eap.ext.vendor_type")
local eap_ext_data    = Field.new("data.data")
local nas_5gs = Dissector.get("nas-5gs")

-- Message-Id, Section 9.3.2.2
local msg_vals = {
	[1] = "5G-Start",
	[2] = "5G-NAS",
	[3] = "5G-Notification",
	[4] = "5G-Stop",
}

-- AN-parameter types in EAP-Response/5G-NAS, Table 9.3.2.2.2-3
local an_vals = {
	[0x01] = "GUAMI",
	[0x02] = "Selected PLMN ID",
	[0x03] = "Requested NSSAI",
	[0x04] = "Establishment cause for non-3GPP access",
	[0x05] = "Selected NID",
	[0x06] = "UE identity",
	[0x07] = "Onboarding indication",
	[0x08] = "GUAMI type",
}

-- Establishment cause for non-3GPP access IE, Section 9.2.2
local n3aec_vals = {
	[0]  = "emergency",
	[1]  = "highPriorityAccess",
	[3]  = "mo-Signalling",
	[4]  = "mo-Data",
	[8]  = "mps-PriorityAccess",
	[9]  = "mcs-PriorityAccess",
	[10] = "mo-SMS",
	[11] = "mo-VoiceCall",
	[12] = "mo-VideoCall",
}

-- UE identity AN-parameter values, Table 9.3.2.2.2-3
local identity_vals = {
	[1] = "SUCI",
	[2] = "5G-GUTI",
}

-- GUAMI AN-parameter values, Table 9.3.2.2.2-3
local guami_type_vals = {
	[1] = "Derived from native 5G-GUTI",
	[2] = "Derived from 4G-GUTI",
}

-- Extended-AN-parameter types in EAP-Response/5G-NAS, Table 9.3.2.2.2-5
local ext_an_vals = {
	[0x06] = "UE identity",
}

-- AN-parameter types in EAP-Request/5G-Notification, Table 9.3.2.2.5-3
local notif_an_vals = {
	[0x01] = "TNGF IPv4 contact info",
	[0x02] = "TNGF IPv6 contact info",
}


-- EAP-5G fields
F.msg_id     = ProtoField.uint8 ("eap5g.message_id", "Message-Id", base.DEC, msg_vals)
F.spare      = ProtoField.uint8 ("eap5g.spare", "Spare", base.HEX)
F.an_len     = ProtoField.uint16("eap5g.an_parameters_length", "AN-parameters length")
F.nas_len    = ProtoField.uint16("eap5g.nas_pdu_length", "NAS-PDU length")
F.ext_an_len = ProtoField.uint16("eap5g.ext_an_parameters_length", "Extended-AN-parameters length")
F.extensions = ProtoField.bytes ("eap5g.extensions", "Extensions")

-- AN-parameters: type, length and value
F.an_type       = ProtoField.uint8 ("eap5g.an_parameter.type", "Type", base.HEX, an_vals)
F.ext_an_type   = ProtoField.uint8 ("eap5g.ext_an_parameter.type", "Type", base.HEX, ext_an_vals)
F.notif_an_type = ProtoField.uint8 ("eap5g.notification_an_parameter.type", "Type", base.HEX, notif_an_vals)
F.param_len     = ProtoField.uint16("eap5g.an_parameter.length", "Length")
F.param_value   = ProtoField.bytes ("eap5g.an_parameter.value", "Value")
F.plmn        = ProtoField.string("eap5g.plmn_id", "PLMN ID")
F.amf_region  = ProtoField.uint8 ("eap5g.guami.amf_region_id", "AMF Region ID")
F.amf_set     = ProtoField.uint16("eap5g.guami.amf_set_id", "AMF Set ID", base.DEC, nil, 0xFFC0)
F.amf_pointer = ProtoField.uint8 ("eap5g.guami.amf_pointer", "AMF Pointer", base.DEC, nil, 0x3F)
F.snssai_len  = ProtoField.uint8 ("eap5g.nssai.snssai_length", "Length of S-NSSAI contents")
F.sst         = ProtoField.uint8 ("eap5g.nssai.sst", "SST")
F.sd          = ProtoField.uint24("eap5g.nssai.sd", "SD", base.HEX)
F.mapped_sst  = ProtoField.uint8 ("eap5g.nssai.mapped_hplmn_sst", "Mapped HPLMN SST")
F.mapped_sd   = ProtoField.uint24("eap5g.nssai.mapped_hplmn_sd", "Mapped HPLMN SD", base.HEX)
F.n3aec       = ProtoField.uint8 ("eap5g.n3aec", "N3AEC", base.DEC, n3aec_vals, 0x0F)
F.nid_mode    = ProtoField.uint8 ("eap5g.nid.assignment_mode", "Assignment mode", base.DEC, nil, 0x0F)
F.nid         = ProtoField.bytes ("eap5g.nid", "NID")
F.identity    = ProtoField.uint8 ("eap5g.ue_identity.type", "Type of identity", base.DEC, identity_vals, 0x07)
F.ue_identity = ProtoField.bytes ("eap5g.ue_identity", "5GS mobile identity")
F.guami_type  = ProtoField.uint8 ("eap5g.guami_type", "GUAMI type", base.DEC, guami_type_vals)
F.tngf_ipv4   = ProtoField.ipv4  ("eap5g.tngf_ipv4", "TNGF IPv4 contact info")
F.tngf_ipv6   = ProtoField.ipv6  ("eap5g.tngf_ipv6", "TNGF IPv6 contact info")


local function is_eap_5g()
	-- Checks if the packet is EAP-Expanded (254), with Vendor-Id 3GPP (10415) and Vendor-Type EAP-5G (3)
	return eap_type() and eap_type().value == 254
		and eap_vendor_id() and eap_vendor_id().value == 10415
		and eap_vendor_type() and eap_vendor_type().value == 3
		and eap_ext_data()
end

local function plmn_to_string(r)
	-- Decodes PLMN ID (MCC, MNC) in BCD format, as in Section 9.2.3
	local b1, b2, b3 = r:range(0, 1):uint(), r:range(1, 1):uint(), r:range(2, 1):uint()
	local mcc = string.format("%d%d%d", b1 % 16, math.floor(b1 / 16), b2 % 16)
	local mnc = string.format("%d%d", b3 % 16, math.floor(b3 / 16))
	if math.floor(b2 / 16) ~= 0xF then
		mnc = mnc .. math.floor(b2 / 16)
	end
	return mcc .. "-" .. mnc
end

local function add_nssai(tree, r)
	-- Decodes NSSAI (list of S-NSSAI), as in TS 24.501 Section 9.11.3.37
	local off, n = 0, 1
	while off < r:len() do
		local slen = r:range(off, 1):uint()
		if off + 1 + slen > r:len() then
			tree:add(r:range(off), "[Malformed: S-NSSAI exceeds AN-parameter length]")
			return
		end
		local st = tree:add(r:range(off, 1 + slen), "S-NSSAI " .. n)
		st:add(F.snssai_len, r:range(off, 1))
		local v = off + 1
		if slen >= 1 then st:add(F.sst, r:range(v, 1)) end
		if slen == 2 then st:add(F.mapped_sst, r:range(v + 1, 1)) end
		if slen >= 4 then st:add(F.sd, r:range(v + 1, 3)) end
		if slen >= 5 then st:add(F.mapped_sst, r:range(v + 4, 1)) end
		if slen >= 8 then st:add(F.mapped_sd, r:range(v + 5, 3)) end
		off = off + 1 + slen
		n = n + 1
	end
end

local function add_an_parameter_value(tree, ptype, v)
	-- Decodes AN-parameters values in EAP-Response/5G-NAS, Section 9.3.2.2.2
	local vlen = v and v:len() or 0
	if ptype == 0x01 and vlen >= 6 then
		-- GUAMI, Section 9.2.1
		tree:add(F.plmn, v:range(0, 3), plmn_to_string(v:range(0, 3)))
		tree:add(F.amf_region, v:range(3, 1))
		tree:add(F.amf_set, v:range(4, 2))
		tree:add(F.amf_pointer, v:range(5, 1))
	elseif ptype == 0x02 and vlen >= 3 then
		-- Selected PLMN ID, Section 9.2.3
		tree:add(F.plmn, v:range(0, 3), plmn_to_string(v:range(0, 3)))
	elseif ptype == 0x03 and vlen > 0 then
		-- Requested NSSAI, 3GPP TS 24.501 Section 9.11.3.37
		add_nssai(tree, v)
	elseif ptype == 0x04 and vlen >= 1 then
		-- Establishment cause for non-3GPP access, Section 9.2.2
		tree:add(F.n3aec, v:range(0, 1))
	elseif ptype == 0x05 and vlen >= 6 then
		-- Selected NID, Section 9.2.7
		tree:add(F.nid_mode, v:range(0, 1))
		tree:add(F.nid, v)
	elseif ptype == 0x06 and vlen >= 1 then
		-- UE identity, 3GPP TS 24.501 Section 9.11.3.4
		tree:add(F.identity, v:range(0, 1))
		tree:add(F.ue_identity, v)
	elseif ptype == 0x08 and vlen >= 1 then
		-- GUAMI type, Section 9.3.2.2.2
		tree:add(F.guami_type, v:range(0, 1))
	elseif vlen > 0 then
		-- All other values are spare
		tree:add(F.param_value, v):append_text(" [Unknown type or unexpected length]")
	end
end

local function add_an_parameters(tree, r, kind)
	-- Decodes the list of AN-parameters: type (1 octet), length (1 or 2 octets), value
	local type_field = (kind == "ext" and F.ext_an_type) or (kind == "notif" and F.notif_an_type) or F.an_type
	local type_vals  = (kind == "ext" and ext_an_vals) or (kind == "notif" and notif_an_vals) or an_vals
	local len_size   = (kind == "ext") and 2 or 1
	local off = 0
	while off < r:len() do
		if off + 1 + len_size > r:len() then
			tree:add(r:range(off), "[Malformed: truncated AN-parameter]")
			return
		end
		local ptype = r:range(off, 1):uint()
		local plen  = r:range(off + 1, len_size):uint()
		if off + 1 + len_size + plen > r:len() then
			tree:add(r:range(off), "[Malformed: AN-parameter length exceeds AN-parameters field]")
			return
		end

		local name = type_vals[ptype] or "Spare (Unknown)"
		local pt = tree:add(r:range(off, 1 + len_size + plen), "AN-parameter: " .. name)
		pt:add(type_field, r:range(off, 1))
		pt:add(F.param_len, r:range(off + 1, len_size))

		local v = plen > 0 and r:range(off + 1 + len_size, plen) or nil
		if kind == "notif" then
			-- AN-parameters in EAP-Request/5G-Notification
			if ptype == 0x01 and plen == 4 then
				pt:add(F.tngf_ipv4, v)
			elseif ptype == 0x02 and plen == 16 then
				pt:add(F.tngf_ipv6, v)
			elseif v then
				pt:add(F.param_value, v):append_text(" [Unknown type or unexpected length]")
			end
		elseif kind == "ext" then
			-- Extended-AN-parameter in EAP-Response/5G-NAS
			if ptype == 0x06 and v then
				pt:add(F.identity, v:range(0, 1))
				pt:add(F.ue_identity, v)
			elseif v then
				pt:add(F.param_value, v):append_text(" [Unknown type]")
			end
		else
			-- AN-parameters in EAP-Response/5G-NAS
			add_an_parameter_value(pt, ptype, v)
		end
		off = off + 1 + len_size + plen
	end
end

local function add_length_field(tree, r, off, len_field, field_name)
	-- Reads a 2-octet length followed by the field it refers to: NAS-PDU, AN-parameters, Extended-AN-parameters
	-- Returns the range of the field and the new offset; nil if malformed.
	if off + 2 > r:len() then
		tree:add(off < r:len() and r:range(off) or r, "[Malformed: " .. field_name .. " length missing]")
		return nil, nil
	end
	tree:add(len_field, r:range(off, 2))
	local flen = r:range(off, 2):uint()
	if off + 2 + flen > r:len() then
		tree:add(r:range(off), "[Malformed: " .. field_name .. " exceeds message length]")
		return nil, nil
	end
	local field = flen > 0 and r:range(off + 2, flen) or nil
	return field, off + 2 + flen
end

local function add_extensions(tree, r, off)
	-- Decodes the Extensions field (Optional)
	if off and off < r:len() then
		tree:add(F.extensions, r:range(off))
	end
end


function proto.dissector(tvb, pinfo, tree)
	-- Checks if the packet is EAP-5G
	if not is_eap_5g() then
		return
	end
	
	pinfo.cols.protocol = "EAP-5G"
	local code = eap_code().value
	local dir  = (code == 1 and "Request") or (code == 2 and "Response") or "Code " .. code
	local r    = eap_ext_data().range
	local st   = tree:add(proto, r)

	-- EAP-5G contains Message-Id (1 octet) and Spare (1 octet)
	if r:len() < 2 then
		st:add(r, "[Malformed: Message-Id or Spare missing]")
		pinfo.cols.info = "EAP-5G Message [Malformed]"
		return
	end

	local msg_id = r:range(0, 1):uint()
	st:add(F.msg_id, r:range(0, 1))
	st:add(F.spare, r:range(1, 1))
	pinfo.cols.info = "EAP-" .. dir .. "/" .. (msg_vals[msg_id] or "Unknown (" .. msg_id .. ")")

	-- Sanity check: 5G-Start is only defined as EAP-Request, 5G-Stop only as EAP-Response
	local expected = { [1] = 1, [4] = 2 }
	if expected[msg_id] and expected[msg_id] ~= code then
		st:add(r:range(0, 1), "[Unexpected: " .. msg_vals[msg_id] .. " is not defined as EAP-" .. dir .. "]")
	end

	local off = 2
	if msg_id == 2 and code == 2 then
		-- EAP-Response/5G-NAS (9.3.2.2.2): AN-parameters, NAS-PDU, Extended-AN-parameters
		local an
		an, off = add_length_field(st, r, off, F.an_len, "AN-parameters")
		if an then
			add_an_parameters(st:add(an, "AN-parameters"), an, "an")
		end

		local nas
		if off then
			nas, off = add_length_field(st, r, off, F.nas_len, "NAS-PDU")
		end

		if off and off + 2 <= r:len() then
			local ext
			ext, off = add_length_field(st, r, off, F.ext_an_len, "Extended-AN-parameters")
			if ext then
				add_an_parameters(st:add(ext, "Extended-AN-parameters"), ext, "ext")
			end
		end

		if nas and nas_5gs then
			pcall(nas_5gs.call, nas_5gs, nas:tvb(), pinfo, tree)
		end

	elseif msg_id == 2 and code == 1 then
		-- EAP-Request/5G-NAS (9.3.2.2.3): NAS-PDU
		local nas
		nas, off = add_length_field(st, r, off, F.nas_len, "NAS-PDU")
		if nas and nas_5gs then
			pcall(nas_5gs.call, nas_5gs, nas:tvb(), pinfo, tree)
		end

	elseif msg_id == 3 and code == 1 then
		-- EAP-Request/5G-Notification (9.3.2.2.5): AN-parameters
		local an
		an, off = add_length_field(st, r, off, F.an_len, "AN-parameters")
		if an then
			add_an_parameters(st:add(an, "AN-parameters"), an, "notif")
		end

	elseif msg_id == 1 or msg_id == 4 or msg_id == 3 then
		-- 5G-Start (9.3.2.2.1), 5G-Stop (9.3.2.2.4), EAP-Response/5G-Notification (9.3.2.2.6)
		
	else
		-- Unknown Message-Id (not decoded)
		st:add(r:range(0, 1), "[Unknown Message-Id: message not decoded]")
		off = nil
	end
	
	-- Include Extensions (Optional)
	add_extensions(st, r, off)
end

register_postdissector(proto)
