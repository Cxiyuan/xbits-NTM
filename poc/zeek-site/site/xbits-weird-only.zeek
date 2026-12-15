##! xbits Batch 1 weird-only output script for Zeek 9.0.2.
##! This script intentionally does NOT load or reference the notice framework,
##! its types, actions, log streams, or any notice counter.
##! It owns the weird event handlers (conn_weird / expired_conn_weird /
##! flow_weird / net_weird / file_weird) and writes to the Log stream path
##! "weird" so the final image's Log::Writer plugin can select stream=weird.
##! No finding/alert is produced; weirds are output observations only.
module XbitsWeird;

export {
	redef enum Log::ID += { LOG };

	global log_policy: Log::PolicyHook;

	type EscapeResult: record {
		value: string;
		truncated: bool;
	};

	const max_name_bytes_after_escape: count = 128 &redef;
	const max_addl_bytes_after_escape: count = 512 &redef;

	type Info: record {
		ts: time &log;
		uid: string &log &optional;
		id: conn_id &log &optional;
		name: string &log;
		name_truncated: bool &log &default=F;
		protocol: string &log &optional;
		addl: string &log &optional;
		addl_truncated: bool &log &default=F;
		source: string &log &optional;
		peer: string &log &default=peer_description;
	};

	global escape_and_truncate: function(s: string, max_bytes: count): EscapeResult;
	global emit_weird: function(name: string, has_uid: bool, uid: string,
	                            has_id: bool, id: conn_id, addl: string, source: string): bool;
	global emit_weird_no_conn: function(name: string, has_uid: bool, uid: string,
	                                    addl: string, source: string): bool;
}

function escape_and_truncate(s: string, max_bytes: count): EscapeResult
	{
	# escape_string() renders bytes outside [32,126] as \xXX and backslash as
	# \\, which deterministically escapes control characters and invalid UTF-8.
	local escaped = escape_string(s);
	if ( |escaped| <= max_bytes )
		return EscapeResult($value=escaped, $truncated=F);
	return EscapeResult($value=sub_bytes(escaped, 1, max_bytes as int), $truncated=T);
	}

function emit_weird_no_conn(name: string, has_uid: bool, uid: string,
                           addl: string, source: string): bool
	{
	local en = escape_and_truncate(name, max_name_bytes_after_escape);
	local rec = Info($ts=network_time(), $name=en$value, $name_truncated=en$truncated);

	if ( has_uid && uid != "" )
		rec$uid = uid;
	if ( addl != "" )
		{
		local ea = escape_and_truncate(addl, max_addl_bytes_after_escape);
		rec$addl = ea$value;
		rec$addl_truncated = ea$truncated;
		}
	if ( source != "" )
		{
		rec$source = source;
		rec$protocol = source;
		}

	return Log::write(LOG, rec);
	}

function emit_weird(name: string, has_uid: bool, uid: string,
                    has_id: bool, id: conn_id, addl: string, source: string): bool
	{
	local en = escape_and_truncate(name, max_name_bytes_after_escape);
	local rec = Info($ts=network_time(), $name=en$value, $name_truncated=en$truncated);

	if ( has_uid && uid != "" )
		rec$uid = uid;
	if ( has_id )
		rec$id = id;
	if ( addl != "" )
		{
		local ea = escape_and_truncate(addl, max_addl_bytes_after_escape);
		rec$addl = ea$value;
		rec$addl_truncated = ea$truncated;
		}
	if ( source != "" )
		{
		rec$source = source;
		rec$protocol = source;
		}

	return Log::write(LOG, rec);
	}

event zeek_init() &priority=5
	{
	Log::create_stream(XbitsWeird::LOG,
	                   Log::Stream($columns=XbitsWeird::Info, $path="weird",
	                               $policy=XbitsWeird::log_policy));
	}

# Core generated weirds in Zeek 9.0.2 (event names confirmed in 9.0.2 source).
event conn_weird(name: string, c: connection, addl: string, source: string)
	{
	emit_weird(name, T, c$uid, T, c$id, addl, source);
	}

event expired_conn_weird(name: string, id: conn_id, uid: string, addl: string, source: string)
	{
	emit_weird(name, T, uid, T, id, addl, source);
	}

event flow_weird(name: string, src: addr, dst: addr, addl: string, source: string)
	{
	# flow_weird has no connection context: omit uid/id instead of fabricating
	# a dummy connection id.
	emit_weird_no_conn(name, F, "", addl, source);
	}

event net_weird(name: string, addl: string, source: string)
	{
	# net_weird has no connection context; omit uid/id.
	emit_weird_no_conn(name, F, "", addl, source);
	}

event file_weird(name: string, f: fa_file, addl: string, source: string)
	{
	# file_weird has no connection context and must preserve the original addl
	# verbatim (never prepend/overwrite it with f$id).
	emit_weird_no_conn(name, F, "", addl, source);
	}
