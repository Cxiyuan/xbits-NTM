##! xbits Batch 1 structured HTTP metadata writer for Zeek 9.0.2.
##! Stream path "xbits_http_structured" maps to stream=meta in the final image.
##!
##! Security boundary:
##!   - never emits Authorization/Proxy-Authorization/Cookie/Cookie2/Set-Cookie/
##!     WWW-Authenticate/Proxy-Authenticate/X-Api-Key/X-Auth-Token/
##!     X-Access-Token/X-Refresh-Token/X-Csrf-Token/X-Session-Token/X-Authorization
##!     values or header entries in request_headers/response_headers;
##!   - preserves original wire header-name casing from the MIME original name;
##!   - preserves header order and duplicate names;
##!   - redacts credentials and strips URI query strings/userinfo;
##!   - http.raw_ref.contains_credentials is a presence-only boolean derived
##!     from actual credential headers (request/response, including interim
##!     1xx blocks) or credential-bearing URI userinfo/query keys; credential
##!     values are never copied into the flag or any structured field;
##!   - records per-header truncated/truncation_reason, http.auth (scheme,
##!     valid non-secret Basic username only, realm, cookie_names) and
##!     http.raw_ref with the frozen four-state shape (present|purged|missing|
##!     not_observed);
##!   - http.auth.session_id is intentionally always null: Cookie values are
##!     credentials and are never parsed, hashed or mapped into session_id;
##!   - http.raw_ref.line_range is supplied by RawHttpTap from the actual raw
##!     wire header blocks (request + interim 1xx + final response lines,
##!     including the terminating blank lines), never inferred from structured
##!     parsed header counts.
##! The record is serialized with to_json() and the Log::Writer plugin unwraps
##! the single json payload field so the emitted meta frame is exactly the
##! nested xbits.event.v1 structured payload shape.
module XbitsHttpStructured;

export {
	redef enum Log::ID += { LOG };
	global log_policy: Log::PolicyHook;

	const credential_headers: set[string] = {
		"AUTHORIZATION",
		"PROXY-AUTHORIZATION",
		"X-AUTHORIZATION",
		"COOKIE",
		"COOKIE2",
		"SET-COOKIE",
		"WWW-AUTHENTICATE",
		"PROXY-AUTHENTICATE",
		"X-API-KEY",
		"X-AUTH-TOKEN",
		"X-ACCESS-TOKEN",
		"X-REFRESH-TOKEN",
		"X-CSRF-TOKEN",
		"X-SESSION-TOKEN",
		"API-KEY",
		"APIKEY"
	} &redef;

	const credential_query_markers: set[string] = {
		"token",
		"secret",
		"password",
		"passwd",
		"pwd",
		"api_key",
		"api-key",
		"apikey",
		"access_key",
		"access-key",
		"auth",
		"authorization",
		"session",
		"sessionid",
		"session_id",
		"credential",
		"credentials",
		"signature",
		"sig",
		"key"
	} &redef;

	const max_header_value_bytes: count = 1024 &redef;
	const raw_ref_states: set[string] = {"present", "purged", "missing", "not_observed"} &redef;

	type HeaderOut: record {
		name: string;
		value: string;
		truncated: bool;
		reason: string &optional;
	};

	type RawRange: record {
		start: count;
		end: count;
	};

	type RawBlockState: record {
		req_blocks: vector of RawRange;
		resp_blocks: vector of RawRange;
	};

	type Txn: record {
		ts: time;
		trans_depth: count &default=0;
		method: string &optional;
		host: string &optional;
		uri: string &optional;
		uri_path: string &optional;
		req_version: string &optional;
		reply_version: string &optional;
		status_code: count &optional;
		status_msg: string &optional;
		req_headers: vector of HeaderOut;
		resp_headers: vector of HeaderOut;
		req_header_names: vector of string;
		resp_header_names: vector of string;
		user_agent: string &optional;
		referrer: string &optional;
		server: string &optional;
		req_content_types: vector of string;
		resp_content_types: vector of string;
		query_names: vector of string;
		request_body_len: count &optional;
		response_body_len: count &optional;
		auth_scheme: string &optional;
		auth_username: string &optional;
		auth_realm: string &optional;
		auth_session_id: string &optional;
		auth_present: bool &default=F;
		auth_length: count &optional;
		cookie_names: vector of string;
		set_cookie_names: vector of string;
		req_block: count;
		resp_blocks: vector of count;
		last_response_interim: bool;
		contains_credentials: bool;
		emitted: bool;
	};

	type ConnState: record {
		req_next: count;
		resp_next: count;
		resp_block_next: count;
		txns: table[count] of Txn;
	};

	type Info: record {
		json: string &log;
	};

	redef record connection += {
		xbits_http_structured_state: ConnState &optional;
	};

	global raw_blocks: table[string] of RawBlockState = table();

	global norm_header: function(name: string): string;
	global is_credential_header: function(name: string): bool;
	global sanitize_uri: function(uri: string): string;
	global raw_ref_object: function(ref_id: string, state: string, line_start: count,
	                                 line_end: count, contains_credentials: bool,
	                                 deletion_proof_ref: string): string;

	# Raised by Xbits::LogWriter RawHttpTap for every emitted raw HTTP header
	# block with the real connection-wide line range from raw wire bytes.
	global xbits_http_raw_block: event(uid: string, is_orig: bool, line_start: count, line_end: count);
}

function new_txn(): Txn
	{
	return Txn($ts=network_time(),
	           $req_headers=vector(),
	           $resp_headers=vector(),
	           $req_header_names=vector(),
	           $resp_header_names=vector(),
	           $req_content_types=vector(),
	           $resp_content_types=vector(),
	           $query_names=vector(),
	           $cookie_names=vector(),
	           $set_cookie_names=vector(),
	           $req_block=0,
	           $resp_blocks=vector(),
	           $last_response_interim=F,
	           $contains_credentials=F,
	           $emitted=F);
	}

function new_conn_state(): ConnState
	{
	return ConnState($req_next=0, $resp_next=0, $resp_block_next=0, $txns=table());
	}

function is_valid_base64_token(token: string): bool
	{
	if ( |token| == 0 || |token| % 4 != 0 )
		return F;
	if ( ! (token == /^[A-Za-z0-9+\/]+={0,2}$/) )
		return F;
	return T;
	}

function is_valid_basic_username(name: string): bool
	{
	if ( |name| == 0 )
		return F;
	# Printable ASCII without whitespace/control/colon; the password part is
	# never retained and credentials are never copied from malformed tokens.
	if ( ! (name == /^[!-~]+$/) )
		return F;
	return T;
	}

function compute_line_range(uid: string, t: Txn): vector of count
	{
	local out: vector of count = vector();
	if ( uid !in raw_blocks )
		return out;
	local blocks = raw_blocks[uid];
	local start: count = 0;
	local end: count = 0;
	if ( t$req_block > 0 && t$req_block <= |blocks$req_blocks| )
		{
		local req_r = blocks$req_blocks[t$req_block - 1];
		start = req_r$start;
		end = req_r$end;
		}
	for ( idx in t$resp_blocks )
		{
		local ord = t$resp_blocks[idx];
		if ( ord > 0 && ord <= |blocks$resp_blocks| )
			{
			local resp_r = blocks$resp_blocks[ord - 1];
			if ( start == 0 || resp_r$start < start )
				start = resp_r$start;
			if ( resp_r$end > end )
				end = resp_r$end;
			}
		}
	if ( start > 0 && end >= start )
		{
		out += start;
		out += end;
		}
	return out;
	}

function norm_header(name: string): string
	{
	return to_upper(gsub(name, /_/, "-"));
	}

function is_credential_header(name: string): bool
	{
	return norm_header(name) in credential_headers;
	}

function strip_ws(s: string): string
	{
	local out = gsub(s, /^[ \t\r\n]+/, "");
	out = gsub(out, /[ \t\r\n]+$/, "");
	return out;
	}

function json_str(s: string): string
	{
	return to_json(s);
	}

function json_string_array(parts: vector of string): string
	{
	local out = "[";
	for ( i in parts )
		{
		if ( i > 0 )
			out = cat(out, ",");
		out = cat(out, json_str(parts[i]));
		}
	return cat(out, "]");
	}

function append_unique_string(parts: vector of string, value: string): vector of string
	{
	for ( i in parts )
		if ( parts[i] == value )
			return parts;
	parts += value;
	return parts;
	}

function bounded_field(s: string): string
	{
	local out = escape_string(s);
	if ( |out| > max_header_value_bytes )
		out = sub_bytes(out, 1, max_header_value_bytes as int);
	return out;
	}

function parse_query_names(uri: string): vector of string
	{
	local names: vector of string = vector();
	local q = strstr(uri, "?");
	if ( q == 0 )
		return names;
	local query = sub_bytes(uri, q + 1, |uri| - q);
	local hash = strstr(query, "#");
	if ( hash > 0 )
		query = sub_bytes(query, 1, hash - 1);
	local parts = split_string(query, /[&;]/);
	for ( i in parts )
		{
		local pair = parts[i];
		if ( pair == "" )
			next;
		local eq = strstr(pair, "=");
		local name = eq > 0 ? sub_bytes(pair, 1, eq - 1) : pair;
		if ( name == "" )
			next;
		# Credential-like query parameter names are never copied into
		# structured meta; keep only non-secret query key names.
		local lower = to_lower(name);
		if ( lower in credential_query_markers ||
		     /token|secret|passw|api[-_]?key|auth|session|credential|signature/ in lower )
			next;
		names = append_unique_string(names, bounded_field(name));
		}
	return names;
	}

function strip_uri_query_and_userinfo(uri: string): string
	{
	local out = uri;
	local q = strstr(out, "?");
	if ( q > 0 )
		out = sub_bytes(out, 1, q - 1);
	local hash = strstr(out, "#");
	if ( hash > 0 )
		out = sub_bytes(out, 1, hash - 1);
	local scheme = strstr(out, "://");
	if ( scheme > 0 )
		{
		local after = scheme + 3;
		if ( after <= |out| )
			{
			local remainder = sub_bytes(out, after, |out| - after + 1);
			local at = strstr(remainder, "@");
			local slash = strstr(remainder, "/");
			if ( at > 0 && (slash == 0 || at < slash) )
				out = sub_bytes(out, after, |out| - after + 1 - at);
			}
		}
	if ( out == "" )
		return "/";
	return out;
	}

function json_nullable(s: string, present: bool): string
	{
	if ( present )
		return to_json(s);
	return "null";
	}

function uri_contains_credentials(uri: string): bool
	{
	# Presence-only detection: authority userinfo (scheme://user:pass@host)
	# and credential-like query parameter names. Query values are never
	# copied into structured output or into this boolean.
	local scheme = strstr(uri, "://");
	if ( scheme > 0 )
		{
		local after = scheme + 3;
		if ( after <= |uri| )
			{
			local remainder = sub_bytes(uri, after, |uri| - after + 1);
			local at = strstr(remainder, "@");
			if ( at > 0 )
				{
				local slash = strstr(remainder, "/");
				local qm = strstr(remainder, "?");
				local auth_end = 0;
				if ( slash > 0 )
					auth_end = slash;
				if ( qm > 0 && (auth_end == 0 || qm < auth_end) )
					auth_end = qm;
				if ( auth_end == 0 || at < auth_end )
					return T;
				}
			}
		}
	local q = strstr(uri, "?");
	if ( q == 0 )
		return F;
	local query = sub_bytes(uri, q + 1, |uri| - q);
	local parts = split_string(query, /[&;]/);
	for ( i in parts )
		{
		local pair = strip_ws(parts[i]);
		if ( pair == "" )
			next;
		local eq = strstr(pair, "=");
		local name = eq > 0 ? strip_ws(sub_bytes(pair, 1, eq - 1)) : pair;
		name = to_lower(name);
		if ( name in credential_query_markers )
			return T;
		if ( /token|secret|passw|api[-_]?key|auth|session|credential|signature/ in name )
			return T;
		}
	return F;
	}

function sanitize_uri(uri: string): string
	{
	local out = uri;
	local q = strstr(out, "?");
	if ( q > 0 )
		out = sub_bytes(out, 1, q - 1);
	local scheme = strstr(out, "://");
	if ( scheme > 0 )
		{
		local after = scheme + 3;
		if ( after <= |out| )
			{
			local remainder = sub_bytes(out, after, |out| - after + 1);
			local at = strstr(remainder, "@");
			if ( at > 0 )
				{
				local slash = strstr(remainder, "/");
				if ( slash == 0 || at < slash )
					{
					local prefix = sub_bytes(out, 1, after - 1);
					local rest = sub_bytes(remainder, at + 1, |remainder| - at);
					out = cat(prefix, rest);
					}
				}
			}
		}
	return out;
	}

function header_entry(name: string, value: string): HeaderOut
	{
	local escaped = escape_string(value);
	local truncated = F;
	local reason = "";
	if ( |escaped| > max_header_value_bytes )
		{
		escaped = sub_bytes(escaped, 1, max_header_value_bytes as int);
		truncated = T;
		reason = "max_header_value_bytes";
		}
	local h = HeaderOut($name=name, $value=escaped, $truncated=truncated);
	if ( truncated )
		h$reason = reason;
	return h;
	}

function header_json(h: HeaderOut): string
	{
	local reason_json = "null";
	if ( h?$reason )
		reason_json = json_str(h$reason);
	return cat("{\"name\":", json_str(h$name),
	           ",\"value\":", json_str(h$value),
	           ",\"truncated\":", h$truncated ? "true" : "false",
	           ",\"truncation_reason\":", reason_json, "}");
	}

function join_strings(parts: vector of string, sep: string): string
	{
	local out = "";
	for ( i in parts )
		{
		if ( i > 0 )
			out = cat(out, sep);
		out = cat(out, parts[i]);
		}
	return out;
	}

function headers_json(headers: vector of HeaderOut): string
	{
	local parts: vector of string = vector();
	for ( i in headers )
		parts += header_json(headers[i]);
	return cat("[", join_strings(parts, ","), "]");
	}

function auth_json(t: Txn): string
	{
	local parts: vector of string = vector();
	for ( name in t$cookie_names )
		parts += json_str(t$cookie_names[name]);
	local scheme = t?$auth_scheme ? t$auth_scheme : "";
	local username = t?$auth_username ? t$auth_username : "";
	local realm = t?$auth_realm ? t$auth_realm : "";
	local session_id = t?$auth_session_id ? t$auth_session_id : "";
	return cat("{\"scheme\":", json_nullable(scheme, t?$auth_scheme),
	           ",\"username\":", json_nullable(username, t?$auth_username),
	           ",\"realm\":", json_nullable(realm, t?$auth_realm),
	           ",\"session_id\":", json_nullable(session_id, t?$auth_session_id),
	           ",\"cookie_names\":[", join_strings(parts, ","), "]}");
	}

function raw_ref_object(ref_id: string, state: string, line_start: count,
                        line_end: count, contains_credentials: bool,
                        deletion_proof_ref: string): string
	{
	# Frozen four states only: present|purged|missing|not_observed.
	# Unknown/rotated is rejected as not_observed rather than inventing a state.
	if ( state !in raw_ref_states )
		return "{\"state\":\"not_observed\"}";
	if ( state == "present" )
		{
		if ( ref_id == "" )
			return "{\"state\":\"not_observed\"}";
		return cat("{\"ref_id\":", json_str(ref_id),
		           ",\"state\":\"present\",\"line_range\":[", line_start, ",",
		           line_end <= line_start ? line_start : line_end,
		           "],\"contains_credentials\":",
		           contains_credentials ? "true" : "false",
		           ",\"sensitivity\":\"restricted_raw\"}");
		}
	if ( state == "purged" )
		{
		if ( ref_id == "" || deletion_proof_ref == "" )
			return "{\"state\":\"missing\"}";
		return cat("{\"ref_id\":", json_str(ref_id),
		           ",\"state\":\"purged\",\"deletion_proof_ref\":",
		           json_str(deletion_proof_ref), "}");
		}
	if ( state == "missing" )
		{
		if ( ref_id != "" )
			return cat("{\"ref_id\":", json_str(ref_id), ",\"state\":\"missing\"}");
		return "{\"state\":\"missing\"}";
		}
	return "{\"state\":\"not_observed\"}";
	}

function build_record_json(c: connection, depth: count, t: Txn): string
	{
	local version = t?$reply_version ? t$reply_version : (t?$req_version ? t$req_version : "");
	local ref_id = fmt("raw-http-%s-%d", c$uid, depth);
	local ranges = compute_line_range(c$uid, t);
	local has_raw = |ranges| == 2;
	local raw_state = (XbitsHttpRaw::raw_enabled && has_raw) ? "present" : "not_observed";
	local line_start: count = has_raw ? ranges[0] : 1;
	local line_end: count = has_raw ? ranges[1] : 1;
	local raw_ref = raw_ref_object(ref_id, raw_state, line_start, line_end,
	                               t$contains_credentials, "");
	local out = cat("{\"ts\":", t$ts,
	                ",\"uid\":", json_str(c$uid),
	                ",\"id.orig_h\":", json_str(fmt("%s", c$id$orig_h)),
	                ",\"id.orig_p\":", port_to_count(c$id$orig_p),
	                ",\"id.resp_h\":", json_str(fmt("%s", c$id$resp_h)),
	                ",\"id.resp_p\":", port_to_count(c$id$resp_p));
	if ( t?$method )
		out = cat(out, ",\"method\":", json_str(t$method));
	if ( t?$host )
		out = cat(out, ",\"host\":", json_str(t$host));
	if ( t?$uri )
		out = cat(out, ",\"uri\":", json_str(t$uri));
	if ( t?$status_code )
		out = cat(out, ",\"status_code\":", t$status_code);
	out = cat(out, ",\"http\":{\"version\":", json_str(version));
	if ( t$trans_depth > 0 )
		out = cat(out, ",\"trans_depth\":", t$trans_depth);
	if ( t?$uri_path )
		out = cat(out, ",\"uri_path\":", json_str(t$uri_path));
	if ( t?$status_msg )
		out = cat(out, ",\"status_msg\":", json_str(t$status_msg));
	if ( t?$user_agent )
		out = cat(out, ",\"user_agent\":", json_str(t$user_agent));
	if ( t?$referrer )
		out = cat(out, ",\"referrer\":", json_str(t$referrer));
	if ( t?$server )
		out = cat(out, ",\"server\":", json_str(t$server));
	if ( t?$request_body_len )
		out = cat(out, ",\"request_body_len\":", t$request_body_len);
	if ( t?$response_body_len )
		out = cat(out, ",\"response_body_len\":", t$response_body_len);
	if ( |t$req_content_types| > 0 )
		out = cat(out, ",\"orig_mime_types\":", json_string_array(t$req_content_types));
	if ( |t$resp_content_types| > 0 )
		out = cat(out, ",\"resp_mime_types\":", json_string_array(t$resp_content_types));
	if ( |t$query_names| > 0 )
		out = cat(out, ",\"query_names\":", json_string_array(t$query_names));
	if ( |t$req_header_names| > 0 )
		out = cat(out, ",\"request_header_names\":", json_string_array(t$req_header_names));
	if ( |t$resp_header_names| > 0 )
		out = cat(out, ",\"response_header_names\":", json_string_array(t$resp_header_names));
	if ( |t$set_cookie_names| > 0 )
		out = cat(out, ",\"set_cookie_names\":", json_string_array(t$set_cookie_names));
	out = cat(out, ",\"auth_present\":", t$auth_present ? "true" : "false");
	if ( t?$auth_length )
		out = cat(out, ",\"auth_length\":", t$auth_length);
	out = cat(out, ",\"request_headers\":", headers_json(t$req_headers),
	          ",\"response_headers\":", headers_json(t$resp_headers),
	          ",\"auth\":", auth_json(t),
	          ",\"raw_ref\":", raw_ref, "}}");
	return out;
	}

function ensure_conn_state(c: connection): ConnState
	{
	if ( ! c?$xbits_http_structured_state )
		c$xbits_http_structured_state = new_conn_state();
	return c$xbits_http_structured_state;
	}

function emit_txn(c: connection, depth: count, t: Txn): bool
	{
	if ( t$emitted )
		return F;
	local json = build_record_json(c, depth, t);
	return Log::write(XbitsHttpStructured::LOG, Info($json=json));
	}

function parse_auth_scheme(value: string, t: Txn): Txn
	{
	local trimmed = strip_ws(value);
	local parts = split_string(trimmed, / /);
	if ( |parts| == 0 || parts[0] == "" )
		return t;
	t$auth_scheme = parts[0];
	# Only a syntactically valid Basic user:pass token contributes the
	# non-secret username part. No-colon tokens, malformed Base64 and all
	# other schemes never write auth.username (the whole decoded token could
	# be a password or bearer secret).
	if ( to_lower(parts[0]) != "basic" || |parts| < 2 )
		return t;
	local token = strip_ws(parts[1]);
	if ( ! is_valid_base64_token(token) )
		return t;
	local decoded = decode_base64(token);
	if ( |decoded| == 0 )
		return t;
	local colon = strstr(decoded, ":");
	if ( colon <= 1 || colon >= |decoded| )
		return t;
	local username = sub_bytes(decoded, 1, colon - 1);
	if ( ! is_valid_basic_username(username) )
		return t;
	t$auth_username = escape_string(username);
	return t;
	}

function parse_realm(value: string, t: Txn): Txn
	{
	local lower = to_lower(value);
	local pos = strstr(lower, "realm=");
	if ( pos == 0 )
		return t;
	local rest = sub_bytes(value, pos + 6, |value| - (pos + 6) + 1);
	rest = strip_ws(rest);
	if ( |rest| > 0 && sub_bytes(rest, 1, 1) == "\"" )
		{
		local endq = strstr(sub_bytes(rest, 2, |rest|), "\"");
		if ( endq > 0 )
			rest = sub_bytes(rest, 2, endq - 1);
		else
			rest = sub_bytes(rest, 2, |rest| - 1);
		}
	else
		{
		local comma = strstr(rest, ",");
		if ( comma > 0 )
			rest = sub_bytes(rest, 1, comma - 1);
		rest = strip_ws(rest);
		}
	if ( |rest| > 0 )
		t$auth_realm = escape_string(rest);
	return t;
	}

function parse_set_cookie_names(value: string, t: Txn): Txn
	{
	local parts = split_string(value, /;/);
	if ( |parts| == 0 )
		return t;
	local pair = strip_ws(parts[0]);
	local eq = strstr(pair, "=");
	local name = eq > 0 ? strip_ws(sub_bytes(pair, 1, eq - 1)) : pair;
	if ( name != "" && ! ( /[=;,\t ]/ in name ) )
		{
		local seen: set[string] = set();
		for ( n in t$set_cookie_names )
			add seen[t$set_cookie_names[n]];
		if ( name !in seen )
			t$set_cookie_names += name;
		}
	return t;
	}

function parse_cookie_names(value: string, t: Txn): Txn
	{
	local seen: set[string] = set();
	for ( n in t$cookie_names )
		add seen[t$cookie_names[n]];
	local parts = split_string(value, /;/);
	for ( i in parts )
		{
		local pair = strip_ws(parts[i]);
		if ( pair == "" )
			next;
		local eq = strstr(pair, "=");
		local name = eq > 0 ? strip_ws(sub_bytes(pair, 1, eq - 1)) : pair;
		if ( name == "" || /[=;,\t ]/ in name )
			next;
		if ( name !in seen )
			{
			add seen[name];
			t$cookie_names += name;
			}
		}
	return t;
	}

event xbits_http_raw_block(uid: string, is_orig: bool, line_start: count, line_end: count)
	{
	if ( uid !in raw_blocks )
		raw_blocks[uid] = RawBlockState($req_blocks=vector(), $resp_blocks=vector());
	local st = raw_blocks[uid];
	local r = RawRange($start=line_start, $end=line_end);
	if ( is_orig )
		st$req_blocks += r;
	else
		st$resp_blocks += r;
	raw_blocks[uid] = st;
	}

event zeek_init() &priority=5
	{
	Log::create_stream(XbitsHttpStructured::LOG,
	                   Log::Stream($columns=XbitsHttpStructured::Info,
	                               $path="xbits_http_structured",
	                               $policy=XbitsHttpStructured::log_policy));
	}

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string) &priority=5
	{
	local st = ensure_conn_state(c);
	st$req_next += 1;
	local depth = st$req_next;
	local t = new_txn();
	t$ts = network_time();
	t$trans_depth = depth;
	t$req_block = depth;
	t$method = escape_string(method);
	t$contains_credentials = uri_contains_credentials(unescaped_URI);
	t$uri = escape_string(sanitize_uri(unescaped_URI));
	local sanitized = sanitize_uri(unescaped_URI);
	t$uri_path = escape_string(strip_uri_query_and_userinfo(sanitized));
	t$query_names = parse_query_names(unescaped_URI);
	t$req_version = version;
	st$txns[depth] = t;
	c$xbits_http_structured_state = st;
	}

event http_reply(c: connection, version: string, code: count, reason: string) &priority=5
	{
	local st = ensure_conn_state(c);
	if ( st$resp_next == 0 )
		st$resp_next = 1;
	local depth = st$resp_next;
	if ( depth in st$txns )
		{
		local existing = st$txns[depth];
		if ( existing?$status_code )
			{
			depth += 1;
			st$resp_next = depth;
			}
		}
	if ( depth !in st$txns )
		st$txns[depth] = new_txn();
	local t = st$txns[depth];
	if ( code >= 100 && code <= 199 )
		{
		# Interim 1xx response: keep it out of the final transaction fields and
		# response_headers; its raw block is still counted in line_range.
		t$last_response_interim = T;
		}
	else
		{
		t$last_response_interim = F;
		t$status_code = code;
		t$status_msg = bounded_field(reason);
		t$reply_version = version;
		t$resp_headers = vector();
		}
	if ( t$ts == 0.0 )
		t$ts = network_time();
	st$txns[depth] = t;
	c$xbits_http_structured_state = st;
	}

event http_all_headers(c: connection, is_orig: bool, hlist: mime_header_list) &priority=5
	{
	local st = ensure_conn_state(c);
	local depth = is_orig ? st$req_next : st$resp_next;
	if ( depth == 0 )
		{
		depth = 1;
		if ( is_orig )
			st$req_next = 1;
		else
			st$resp_next = 1;
		}
	if ( depth !in st$txns )
		st$txns[depth] = new_txn();
	local t = st$txns[depth];

	if ( !is_orig )
		{
		# RawHttpTap emits one event per raw response header block in wire
		# order; record the ordinal for both interim 1xx and final blocks.
		st$resp_block_next += 1;
		t$resp_blocks += st$resp_block_next;
		if ( t?$last_response_interim && t$last_response_interim )
			{
			# Never mix interim 1xx headers into final response_headers; the
			# presence of a credential header still marks the transaction.
			for ( k in hlist )
				{
				if ( is_credential_header(hlist[k]$original_name) )
					t$contains_credentials = T;
				}
			st$txns[depth] = t;
			c$xbits_http_structured_state = st;
			return;
			}
		}

	local headers = is_orig ? t$req_headers : t$resp_headers;

	local keys: vector of count = vector();
	for ( k in hlist )
		keys += k;
	sort(keys);
	for ( idx in keys )
		{
		local h = hlist[keys[idx]];
		local original = h$original_name;
		local upper = norm_header(original);
		if ( is_orig )
			t$req_header_names = append_unique_string(t$req_header_names, bounded_field(original));
		else
			t$resp_header_names = append_unique_string(t$resp_header_names, bounded_field(original));
		if ( upper in credential_headers )
			{
			t$contains_credentials = T;
			# Credential headers never enter the structured header arrays; only
			# non-secret auth metadata is retained. Request Authorization sets
			# scheme/username; response WWW-Authenticate can add realm only.
			if ( is_orig && (upper == "AUTHORIZATION" ||
			                 upper == "PROXY-AUTHORIZATION" ||
			                 upper == "X-AUTHORIZATION") )
				{
				t$auth_present = T;
				t$auth_length = |h$value|;
				t = parse_auth_scheme(h$value, t);
				}
			else if ( !is_orig && (upper == "WWW-AUTHENTICATE" ||
			                       upper == "PROXY-AUTHENTICATE") )
				t = parse_realm(h$value, t);
			else if ( is_orig && upper == "COOKIE" )
				t = parse_cookie_names(h$value, t);
			else if ( !is_orig && upper == "SET-COOKIE" )
				t = parse_set_cookie_names(h$value, t);
			next;
			}
		if ( is_orig && upper == "HOST" && !t?$host )
			t$host = escape_string(h$value);
		if ( is_orig && upper == "USER-AGENT" && !t?$user_agent )
			t$user_agent = bounded_field(h$value);
		if ( is_orig && upper == "REFERER" && !t?$referrer )
			t$referrer = bounded_field(h$value);
		if ( !is_orig && upper == "SERVER" && !t?$server )
			t$server = bounded_field(h$value);
		if ( upper == "CONTENT-TYPE" )
			{
			local ct = bounded_field(h$value);
			if ( is_orig )
				t$req_content_types = append_unique_string(t$req_content_types, ct);
			else
				t$resp_content_types = append_unique_string(t$resp_content_types, ct);
			}
		headers += header_entry(original, h$value);
		}
	if ( is_orig )
		t$req_headers = headers;
	else
		t$resp_headers = headers;
	st$txns[depth] = t;
	c$xbits_http_structured_state = st;
	}

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat) &priority=-5
	{
	if ( !c?$xbits_http_structured_state )
		return;
	local st = c$xbits_http_structured_state;
	local depth = is_orig ? st$req_next : (st$resp_next == 0 ? 1 : st$resp_next);
	if ( depth in st$txns )
		{
		local recorded = st$txns[depth];
		if ( is_orig )
			recorded$request_body_len = stat$body_length;
		else
			recorded$response_body_len = stat$body_length;
		st$txns[depth] = recorded;
		c$xbits_http_structured_state = st;
		}
	if ( is_orig )
		return;
	if ( depth !in st$txns )
		return;
	local t = st$txns[depth];
	if ( t?$last_response_interim && t$last_response_interim )
		return;
	if ( t?$status_code && t$status_code >= 100 && t$status_code <= 199 )
		return;
	if ( !t$emitted )
		{
		# Wait for the RawHttpTap line-range event if it has not been
		# dispatched yet; connection_state_remove retries with all events.
		if ( XbitsHttpRaw::raw_enabled && |compute_line_range(c$uid, t)| != 2 )
			return;
		emit_txn(c, depth, t);
		t$emitted = T;
		st$txns[depth] = t;
		c$xbits_http_structured_state = st;
		}
	}

event connection_state_remove(c: connection) &priority=-10
	{
	if ( c?$xbits_http_structured_state )
		{
		local st = c$xbits_http_structured_state;
		for ( depth in st$txns )
			{
			local t = st$txns[depth];
			if ( !t$emitted && !( t?$last_response_interim && t$last_response_interim ) )
				{
				emit_txn(c, depth, t);
				t$emitted = T;
				st$txns[depth] = t;
				}
			}
		c$xbits_http_structured_state = st;
		}
	local uid = c$uid;
	if ( uid in raw_blocks )
		delete raw_blocks[uid];
	}
