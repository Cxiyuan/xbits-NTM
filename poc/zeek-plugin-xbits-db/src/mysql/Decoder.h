// MySQL wire decoder for xbits-db (shared xbits::db DTO, Zeek-independent).
//
// The caller passes reassembled unidirectional TCP byte chunks in capture
// order.  Partial packets/frames are buffered internally.  Raw SQL/literals/
// credentials/auth material/result rows/error text/local-infile data never
// enter any returned Observation.
#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "analyzer/decoder.h"
#include "common/algorithms.h"
#include "common/observation.h"
#include "common/tls_state_machine.h"

namespace xbits::db::mysql {

enum class CharsetFamily { kUtf8, kLatin1, kUnsupported };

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
    enum class RespPhase {
        AwaitFirst,
        Columns,
        ColumnEof,
        Rows,
        FetchRows,
        PrepareMeta,
        AwaitLocalInfileResult,
    };

    struct PendingResultSet {
        std::uint32_t resultset_index = 0;
        std::uint64_t returned_rows = 0;
        std::uint64_t result_bytes = 0;
        bool terminated = false;
        bool affected_rows_present = false;
        std::uint64_t affected_rows = 0;
    };

    struct PendingCommand {
        std::uint32_t statement_index = 0;
        std::string command_name;
        bool command_unknown = false;
        bool sql_command = false;
        std::string sql_template;
        std::string sql_sha256;
        ReasonCode sql_missing_reason = ReasonCode::kFieldDecodeUnsupported;
        bool sql_ok = false;
        bool sql_missing_decode_unsupported = false;
        std::string sql_class;
        bool sql_class_unsupported = false;
        bool stmt_id_present = false;
        std::uint32_t stmt_id = 0;
        std::string schema;
        bool schema_present = false;
        bool is_prepare = false;
        bool is_execute = false;
        bool is_fetch = false;
        bool is_change_user = false;
        bool is_init_db = false;
        std::string pending_schema;
        std::string pending_username;
        std::string pending_auth_plugin;
        // Wire-form flag: COM_CHANGE_USER carries a database field only when the
        // packet includes it, which is independent of whether its value is a
        // printable string (an empty value clears the schema).
        bool has_schema = false;
        bool pending_username_present = false;
        bool pending_plugin_present = false;
        bool pending_charset_present = false;
        CharsetFamily pending_charset = CharsetFamily::kUtf8;
        RespPhase phase = RespPhase::AwaitFirst;
        std::uint32_t params_remaining = 0;
        std::uint32_t columns_remaining = 0;
        int prepare_stage = 0;
        bool prepare_eof_pending = false;
        bool affected_rows_present = false;
        std::uint64_t affected_rows = 0;
        bool error = false;
        bool protocol_fault = false;
        MultiObservation<std::string> err_errno;
        MultiObservation<std::string> err_sqlstate;
        MultiObservation<std::string> err_phase;
        bool local_infile_seen = false;
        bool local_infile_applicable = false;
        bool in_transaction_known = false;
        bool in_transaction = false;
        std::vector<PendingResultSet> result_sets;
        bool aborted = false;
        bool no_response = false;
    };

    struct PreparedMeta {
        bool ok = false;
        std::string sql_template;
        std::string sql_sha256;
        ReasonCode fail_reason = ReasonCode::kFieldDecodeUnsupported;
        std::string sql_class;
        bool sql_class_unsupported = false;
        std::uint32_t num_params = 0;
        std::uint32_t num_columns = 0;
    };

    void process_client();
    void process_server();
    void process_tls_buffer(bool from_client);
    void parse_greeting(const std::string& payload);
    void parse_handshake_response(const std::string& payload);
    void handle_client_command(const std::string& payload);
    void handle_server_packet(const std::string& payload);
    void defer_current_error();
    void flush_deferred_error();
    void flush_leading_no_response();
    void handle_auth_packet(const std::string& payload);
    void handle_error_packet(const std::string& payload, PendingCommand* cmd,
                             bool auth_phase);
    void handle_ok_packet(const std::string& payload, PendingCommand* cmd,
                          bool auth_phase, bool after_resultset);
    void finalize_command(PendingCommand&& cmd, bool truncated,
                          ReasonCode trunc_reason = ReasonCode::kObjectMissing,
                          bool has_trunc_reason = false);
    void emit_aborted_unknown(const std::string& name, bool unknown);
    PendingCommand make_sql_command(const std::string& command,
                                    const std::string& sql,
                                    bool split_failed);
    static std::vector<std::string> split_mysql_statements(
        const std::string& sql, bool& ok);

    Observation build_session_observation(std::int64_t ts) const;
    Observation build_statement_observation(PendingCommand& cmd, bool truncated,
                                            ReasonCode trunc_reason,
                                            bool has_trunc_reason) const;
    Observation build_result_set_observation(
        const PendingCommand& cmd, const PendingResultSet& rs, bool truncated,
        ReasonCode trunc_reason = ReasonCode::kObjectMissing,
        bool has_trunc_reason = false) const;

    static std::string format_hex_u64(std::uint64_t value);
    static bool parse_lenenc(const std::string& payload, std::size_t& offset,
                             std::uint64_t& value);
    static bool parse_ok_body(const std::string& payload, std::size_t offset,
                              bool protocol_41, std::uint64_t& affected_rows,
                              std::uint16_t& status_flags);
    static bool parse_err_body(const std::string& payload,
                               std::uint32_t& errno_value, std::string& sqlstate,
                               bool& sqlstate_malformed);
    static bool is_eof_packet(const std::string& payload);
    static bool is_valid_sqlstate(const std::string& value);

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
    bool tls_reassembly_ = false;

    bool greeting_seen_ = false;
    bool server_version_present_ = false;
    // The greeting carried server_version with an empty value (legal on the
    // wire, but a non-empty cell is required by the contract).
    bool server_version_empty_ = false;
    std::string server_version_;
    bool capability_present_ = false;
    std::uint32_t capability_flags_ = 0;
    bool connection_id_present_ = false;
    std::uint32_t connection_id_ = 0;
    bool auth_plugin_present_ = false;
    std::string auth_plugin_;

    bool ssl_requested_known_ = false;
    bool ssl_requested_ = false;
    bool ssl_negotiated_known_ = false;
    bool ssl_negotiated_ = false;
    bool ssl_await_tls_ = false;
    bool tls_mode_ = false;
    TlsStateMachine tls_;

    bool handshake_response_seen_ = false;
    bool client_protocol_41_ = true;
    bool client_deprecate_eof_ = false;
    bool client_ssl_flag_ = false;
    bool username_present_ = false;
    std::string username_;
    bool schema_present_ = false;
    std::string schema_;
    std::uint32_t client_capabilities_ = 0;

    bool auth_phase_active_ = false;
    bool auth_ok_seen_ = false;
    bool auth_result_known_ = false;
    bool auth_success_ = false;
    bool auth_failed_seen_ = false;

    bool any_error_ = false;
    bool protocol_error_seen_ = false;
    std::vector<std::vector<FieldCell>> session_error_blocks_;
    bool in_transaction_known_ = false;
    bool in_transaction_ = false;
    bool local_infile_active_ = false;

    std::uint32_t statement_index_next_ = 0;
    CharsetFamily text_charset_ = CharsetFamily::kUtf8;
    std::optional<ReasonCode> text_fault_reason_;
    bool auth_phase_initial_ = true;
    std::deque<PendingCommand> pending_;
    std::deque<std::string> orphan_server_packets_;
    std::optional<PendingCommand> deferred_error_cmd_;
    std::map<std::uint32_t, PreparedMeta> prepared_;
    std::vector<Observation> out_;
};

} // namespace xbits::db::mysql
