##! This script reports on packet loss from the various packet sources.
##! xbits final image: notice framework is unloaded; dropped-packet notices
##! are removed, while periodic packet statistics collection remains harmless.

module PacketFilter;

export {
	## This is the interval between individual statistics collection.
	const stats_collection_interval = 5min;
}

event net_stats_update(last_stat: NetStats)
	{
	schedule stats_collection_interval { net_stats_update(get_net_stats()) };
	}

event zeek_init()
	{
	# Since this currently only calculates packet drops, let's skip the stats
	# collection if reading traces.
	if ( ! reading_traces() )
		schedule stats_collection_interval { net_stats_update(get_net_stats()) };
	}
