##! Shared xbits database observation logs. Each stream contains one safe JSON
##! wrapper column; xbits-logwriter unwraps it onto the meta stream.
@load base/protocols/postgresql
@load base/protocols/mysql
@load base/protocols/redis

module XbitsDB;

export {
	option engine_id: string = "";
	option capture_scope_id: string = "";

	redef enum Log::ID += {
		LOG_POSTGRESQL,
		LOG_MYSQL,
		LOG_REDIS,
		LOG_MSSQL,
		LOG_ORACLE,
	};

	type Info: record {
		json: string &log;
	};
}

event zeek_init() &priority=5
	{
	Log::create_stream(XbitsDB::LOG_POSTGRESQL,
	                   Log::Stream($columns=XbitsDB::Info,
	                               $path="xbits_db_postgresql"));
	Log::create_stream(XbitsDB::LOG_MYSQL,
	                   Log::Stream($columns=XbitsDB::Info,
	                               $path="xbits_db_mysql"));
	Log::create_stream(XbitsDB::LOG_REDIS,
	                   Log::Stream($columns=XbitsDB::Info,
	                               $path="xbits_db_redis"));
	Log::create_stream(XbitsDB::LOG_MSSQL,
	                   Log::Stream($columns=XbitsDB::Info,
	                               $path="xbits_db_mssql"));
	Log::create_stream(XbitsDB::LOG_ORACLE,
	                   Log::Stream($columns=XbitsDB::Info,
	                               $path="xbits_db_oracle"));
	}

# Run after base protocols create their plaintext PostgreSQL/MySQL/Redis logs.
event zeek_init() &priority=-10
	{
	Log::disable_stream(PostgreSQL::LOG);
	Log::disable_stream(mysql::LOG);
	Log::disable_stream(Redis::LOG);
	}

event xbits_db_observation(protocol: string, json: string)
	{
	local rec = XbitsDB::Info($json=json);
	if ( protocol == "postgresql" )
		Log::write(XbitsDB::LOG_POSTGRESQL, rec);
	else if ( protocol == "mysql" )
		Log::write(XbitsDB::LOG_MYSQL, rec);
	else if ( protocol == "redis" )
		Log::write(XbitsDB::LOG_REDIS, rec);
	else if ( protocol == "mssql" )
		Log::write(XbitsDB::LOG_MSSQL, rec);
	else if ( protocol == "oracle" )
		Log::write(XbitsDB::LOG_ORACLE, rec);
	}
