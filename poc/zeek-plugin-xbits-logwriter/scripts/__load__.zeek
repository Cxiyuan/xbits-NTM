##! xbits-logwriter load script.
##! The plugin sends raw JSON log records to the local xbits gateway using
##! length_prefix_u32be framing. It never writes local log files, never loads
##! the notice framework, and never builds xbits.event.v1 envelopes or
##! assigns epoch/seq/event_id.

redef Log::default_writer = Log::WRITER_XBITSLOGWRITER;

