// Redis RESP2/RESP3 wire decoder for xbits-db (shared xbits::db DTO).
//
// Pipeline commands are never merged; each command is its own db.command unit
// with a monotonic 1-based pipeline_index, and every reply is a db.result_set
// child carrying the same pipeline key.  Raw keys/values/scripts/auth material
// (including binary bytes) never enter any returned Observation.
#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "analyzer/decoder.h"
#include "common/algorithms.h"
#include "common/observation.h"
#include "common/tls_state_machine.h"

namespace xbits::db::redis {

class Decoder final : public xbits::db::Decoder {
  public:
    Decoder();
    std::string_view protocol_name() const noexcept override;
    std::string_view analyzer_version() const noexcept override;

    ObservationBatch Feed(Direction direction,
                          std::span<const std::uint8_t> bytes,
                          std::uint64_t capture_ts_ns) override;
    ObservationBatch Feed(Direction direction, const std::string& data,
                          std::uint64_t capture_ts_ns);
    ObservationBatch Feed(Direction direction,
                          const std::vector<std::uint8_t>& data,
                          std::uint64_t capture_ts_ns);
    void NotifyCaptureLoss(std::uint64_t capture_ts_ns) override;
    void NotifyMalformed(std::uint64_t capture_ts_ns) override;
    ObservationBatch Finish(std::uint64_t capture_ts_ns) override;

    bool encryption_established() const noexcept;
    bool has_protocol_fault() const noexcept;

  private:
    std::vector<Observation> feed_local(Direction direction,
                                        const std::uint8_t* data,
                                        std::size_t len,
                                        std::int64_t capture_ts_ns);
    std::vector<Observation> finish_local(std::int64_t capture_ts_ns);
    struct PendingCommand {
        std::uint32_t pipeline_index = 0;
        std::string command;
        bool subcommand_present = false;
        std::string subcommand;
        bool argc_present = false;
        std::uint64_t argc = 0;
        bool db_index_present = false;
        bool db_index_bad = false;
        std::uint32_t db_index = 0;
        bool username_present = false;
        std::string username;
        bool auth_command = false;
        bool auth_mechanism_present = false;
        std::string auth_mechanism;
        bool auth_invalid = false;
        bool has_key = false;
        std::string key_sha256;
        std::uint32_t key_bytes = 0;
        bool key_redacted = false;
        bool eval_present = false;
        bool eval_applicable = false;
        std::string eval_script_sha256;
        bool payload_present = false;
        std::uint64_t payload_bytes = 0;

        bool reply_received = false;
        bool reply_type_present = false;
        bool reply_type_enum_unknown = false;
        bool reply_type_decode_unsupported = false;
        std::string reply_type;
        bool reply_payload_present = false;
        std::uint64_t reply_payload_bytes = 0;
        bool error = false;
        bool protocol_fault = false;
        std::vector<std::vector<FieldCell>> error_blocks;
    };

    struct ReplyInfo {
        char wire_type = 0;
        std::string canonical_type;
        bool is_null = false;
        bool type_enum_unknown = false;
        bool type_decode_unsupported = false;
        bool is_error = false;
        std::string error_bytes;
        bool error_too_large = false;
        std::uint64_t payload_bytes = 0;
        bool resp3_marker = false;
    };

    void process_client();
    void process_server();
    void process_tls_buffer(bool from_client);
    void handle_client_args(const std::vector<std::string>& args);
    void handle_server_reply(const ReplyInfo& info);
    bool try_parse_client_command(std::size_t& consumed,
                                  std::vector<std::string>& args,
                                  bool& need_more) const;
    static bool parse_reply(const std::vector<std::uint8_t>& buf, std::size_t pos,
                            std::size_t& consumed, int depth, bool capture_error,
                            bool& need_more, ReplyInfo& info);
    static bool find_crlf(const std::vector<std::uint8_t>& buf, std::size_t start,
                          std::size_t& crlf_pos, bool& need_more);
    static bool parse_line_int(const std::vector<std::uint8_t>& buf,
                               std::size_t start, std::size_t& after_crlf,
                               std::int64_t& value, bool& need_more);
    static bool parse_uint32(const std::string& text, std::uint32_t& out);
    static void handle_error_update(PendingCommand& cmd,
                                    const ReplyInfo& info);

    Observation build_session_observation(std::int64_t ts) const;
    Observation build_command_observation(const PendingCommand& cmd,
                                          bool truncated,
                                          ReasonCode trunc_reason,
                                          bool has_trunc_reason,
                                          bool partial_request) const;
    Observation build_result_set_observation(const PendingCommand& cmd,
                                             bool truncated,
                                             ReasonCode trunc_reason,
                                             bool has_trunc_reason) const;
    static const char* key_arg_kind(const std::string& command);

    std::vector<ReasonCode> active_fault_reasons() const;
    void sanitize_text_fields(Observation& obs);
    std::optional<ReasonCode> primary_fault_reason() const;
    void update_tls_faults();

    std::vector<std::uint8_t> client_buf_;
    std::vector<std::uint8_t> server_buf_;
    std::int64_t last_ts_ns_ = 0;
    bool finished_ = false;
    bool malformed_ = false;
    bool truncated_ = false;
    bool capture_loss_ = false;
    bool protocol_fault_ = false;
    bool tls_mode_ = false;
    bool tls_reassembly_ = false;
    TlsStateMachine tls_;
    bool seen_valid_frame_ = false;

    bool saw_resp3_ = false;
    bool resp3_requested_ = false;
    bool resp_version_unknown_ = false;
    std::uint32_t db_index_current_ = 0;

    bool auth_seen_ = false;
    MultiObservation<std::string> session_auth_mechanism_obs_;
    bool session_username_present_ = false;
    std::string session_username_;
    bool session_auth_success_seen_ = false;
    bool session_auth_success_ = false;
    bool session_auth_failed_seen_ = false;
    bool session_auth_reply_pending_ = false;

    bool any_error_ = false;
    std::vector<std::vector<FieldCell>> session_error_blocks_;

    std::uint32_t pipeline_index_next_ = 0;
    std::deque<PendingCommand> pending_;
    std::vector<Observation> out_;
    bool text_charset_unsupported_ = false;
    std::optional<ReasonCode> text_fault_reason_;
};

} // namespace xbits::db::redis
