event zeek_init() &priority=-20
	{
	assert XbitsDB::engine_id == "";
	assert XbitsDB::capture_scope_id == "";

	assert XbitsDB::LOG_POSTGRESQL in Log::active_streams;
	assert XbitsDB::LOG_MYSQL in Log::active_streams;
	assert XbitsDB::LOG_REDIS in Log::active_streams;
	assert XbitsDB::LOG_MSSQL in Log::active_streams;
	assert XbitsDB::LOG_ORACLE in Log::active_streams;

	assert PostgreSQL::LOG !in Log::active_streams;
	assert mysql::LOG !in Log::active_streams;
	assert Redis::LOG !in Log::active_streams;

	print "xbits-db-script-contract: PASS";
	}
