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
##!   - records per-header truncated/truncation_reason, http.auth (scheme,
##!     username only, realm, session_id, cookie_names) and http.raw_ref with
##!     the frozen four-state shape (present|purged|missing|not_observed).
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

	const max_header_value_bytes: count = 1024 &redef;
	const raw_ref_states: set[string] = {"present", "purged", "missing", "not_observed"} &redef;

	type HeaderOut: record {
		name: string;
		value: string;
		truncated: bool;
		reason: string &optional;
	};

	type Txn: record {
		ts: time;
		method: string &optional;
		host: string &optional;
		uri: string &optional;
		req_version: string &optional;
		reply_version: string &optional;
		status_code: count &optional;
		req_headers: vector of HeaderOut;
		resp_headers: vector of HeaderOut;
		auth_scheme: string &optional;
		auth_username: string &optional;
		auth_realm: string &optional;
		auth_session_id: string &optional;
		cookie_names: vector of string;
		emitted: bool;
	};

	type ConnState: record {
		req_next: count;
		resp_next: count;
		txns: table[count] of Txn;
	};

	type Info: record {
		json: string &log;
	};

	redef record connection += {
		xbits_http_structured_state: ConnState &optional;
	};

	global norm_header: function(name: string): string;
	global is_credential_header: function(name: string): bool;
	global sanitize_uri: function(uri: string): string;
	global raw_ref_object: function(ref_id: string, state: string, line_start: count,
	                                 line_end: count, contains_credentials: bool,
	                                 deletion_proof_ref: string): string;
}

function new_txn(): Txn
	{
	return Txn($ts=network_time(),
	           $req_headers=vector(),
	           $resp_headers=vector(),
	           $cookie_names=vector(),
	           $emitted=F);
	}

function new_conn_state(): ConnState
	{
	return ConnState($req_next=0, $resp_next=0, $txns=table());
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

function json_nullable(s: string, present: bool): string
	{
	if ( present )
		return to_json(s);
	return "null";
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
	local line_count = |t$req_headers| + |t$resp_headers| + 2;
	local ref_id = fmt("raw-http-%s-%d", c$uid, depth);
	local raw_state = XbitsHttpRaw::raw_enabled ? "present" : "not_observed";
	local raw_ref = raw_ref_object(ref_id, raw_state, 1, line_count, T, "");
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
	out = cat(out, ",\"http\":{\"version\":", json_str(version),
	          ",\"request_headers\":", headers_json(t$req_headers),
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
	if ( to_lower(parts[0]) == "basic" && |parts| >= 2 )
		{
		local token = strip_ws(parts[1]);
		# Only the non-secret Basic username is retained; password is discarded.
		local decoded = decode_base64(token);
		local colon = strstr(decoded, ":");
		if ( colon > 0 )
			t$auth_username = sub_bytes(decoded, 1, colon - 1);
		else if ( |decoded| > 0 )
			t$auth_username = decoded;
		}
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
	t$method = escape_string(method);
	t$uri = escape_string(sanitize_uri(unescaped_URI));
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
		if ( existing?$status_code &&
		     ! ( existing$status_code >= 100 && existing$status_code <= 199 ) )
			{
			depth += 1;
			st$resp_next = depth;
			}
		}
	if ( depth !in st$txns )
		st$txns[depth] = new_txn();
	local t = st$txns[depth];
	t$status_code = code;
	t$reply_version = version;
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
		if ( upper in credential_headers )
			{
			# Credential headers never enter the structured header arrays; only
			# non-secret auth metadata is retained. Request Authorization sets
			# scheme/username; response WWW-Authenticate can add realm only.
			if ( is_orig && (upper == "AUTHORIZATION" ||
			                 upper == "PROXY-AUTHORIZATION" ||
			                 upper == "X-AUTHORIZATION") )
				t = parse_auth_scheme(h$value, t);
			else if ( !is_orig && (upper == "WWW-AUTHENTICATE" ||
			                       upper == "PROXY-AUTHENTICATE") )
				t = parse_realm(h$value, t);
			else if ( is_orig && upper == "COOKIE" )
				t = parse_cookie_names(h$value, t);
			next;
			}
		if ( is_orig && upper == "HOST" && !t?$host )
			t$host = escape_string(h$value);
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
	if ( is_orig || !c?$xbits_http_structured_state )
		return;
	local st = c$xbits_http_structured_state;
	local depth = st$resp_next == 0 ? 1 : st$resp_next;
	if ( depth !in st$txns )
		return;
	local t = st$txns[depth];
	if ( t?$status_code && t$status_code >= 100 && t$status_code <= 199 )
		return;
	if ( !t$emitted )
		{
		emit_txn(c, depth, t);
		t$emitted = T;
		st$txns[depth] = t;
		c$xbits_http_structured_state = st;
		}
	}

event connection_state_remove(c: connection) &priority=-10
	{
	if ( !c?$xbits_http_structured_state )
		return;
	local st = c$xbits_http_structured_state;
	for ( depth in st$txns )
		{
		local t = st$txns[depth];
		if ( !t$emitted )
			{
			emit_txn(c, depth, t);
			t$emitted = T;
			st$txns[depth] = t;
			}
		}
	c$xbits_http_structured_state = st;
	}
