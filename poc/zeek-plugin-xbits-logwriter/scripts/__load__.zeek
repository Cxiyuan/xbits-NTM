# xbits-logwriter draft load script.
# The plugin sends raw log records to the local Kafka gateway socket using
# length_prefix_u32be framing; it never writes local log files and never
# builds xbits.event.v1 envelopes or assigns epoch/seq/event_id.
