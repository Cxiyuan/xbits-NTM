##! Spicy framework entry point (notice-unloaded final image build).
##! The upstream notice action on max_file_depth_exceeded is intentionally
##! removed; the event handler remains as a no-op so the startup closure
##! contains no notice framework references or notice actions.

module Spicy;

event max_file_depth_exceeded(f: fa_file, args: Files::AnalyzerArgs, limit: count)
    {
    # xbits final image: notice framework is unloaded; no notice is emitted.
    }
