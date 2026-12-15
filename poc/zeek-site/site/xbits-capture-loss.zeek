##! xbits notice-free capture loss policy for Zeek 9.0.2.
##! This local implementation owns the capture_loss stream without loading any
##! notice framework script or emitting notice actions.  It keeps the upstream
##! measurement semantics (ACK gaps / ACKs seen per peer and watch interval)
##! so the consumer can reconcile loss buckets against capture_loss fields.
module XbitsCaptureLoss;

export {
	redef enum Log::ID += { LOG };

	global log_policy: Log::PolicyHook;

	type Info: record {
		ts: time &log;
		ts_delta: interval &log;
		peer: string &log;
		gaps: count &log;
		acks: count &log;
		percent_lost: double &log;
	};

	option watch_interval = 15mins;
	option initial_watch_interval = 1mins;

	global log_capture_loss: event(rec: Info);
}

event XbitsCaptureLoss::take_measurement(last_ts: time, last_acks: count, last_gaps: count)
	{
	if ( last_ts == 0 )
		{
		schedule initial_watch_interval { XbitsCaptureLoss::take_measurement(network_time(), 0, 0) };
		return;
		}

	local now = network_time();
	local g = get_gap_stats();
	local acks = g$ack_events - last_acks;
	local gaps = g$gap_events - last_gaps;
	local pct_lost = (acks == 0) ? 0.0 : (100 * (1.0 * gaps) / (1.0 * acks));
	local info = Info($ts=now,
	                  $ts_delta=now-last_ts,
	                  $peer=peer_description,
	                  $acks=acks, $gaps=gaps,
	                  $percent_lost=pct_lost);
	Log::write(LOG, info);
	schedule watch_interval { XbitsCaptureLoss::take_measurement(now, g$ack_events, g$gap_events) };
	}

event zeek_init() &priority=5
	{
	Log::create_stream(LOG,
	                   Log::Stream($columns=Info, $path="capture_loss",
	                               $ev=log_capture_loss, $policy=log_policy));
	if ( reading_live_traffic() || reading_traces() )
		schedule initial_watch_interval { XbitsCaptureLoss::take_measurement(network_time(), 0, 0) };
	}
