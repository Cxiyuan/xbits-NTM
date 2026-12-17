// PostgreSQL wire decoder for xbits-db (shared xbits::db DTO, Zeek-independent).
//
// The caller passes reassembled unidirectional TCP byte chunks in capture
// order.  The decoder buffers partial frames internally; Finish() flushes
// incomplete units with the ranked fault reason.  Raw SQL/literals/passwords/
// auth material/error text/COPY data never enter any returned Observation.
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

namespace xbits::db::postgresql {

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
    struct PendingResultSet {
        std::uint32_t resultset_index = 0;
        bool has_row_count = false;
        std::uint64_t row_count = 0;
    };

    struct PendingStatement {
        std::uint32_t statement_index = 0;
        std::string query_kind;
        bool extended = false;
        std::string portal_name;
        std::string sql_template;
        std::string sql_sha256;
        ReasonCode sql_missing_reason = ReasonCode::kFieldDecodeUnsupported;
        bool sql_ok = false;
        bool has_command_complete = false;
        std::string command_tag;
        bool has_row_count = false;
        std::uint64_t row_count = 0;
        bool error = false;
        MultiObservation<std::string> err_sqlstate;
        MultiObservation<std::string> err_phase;
        MultiObservation<std::string> err_sha;
        bool copy_seen = false;
        std::string copy_direction;
        std::uint64_t copy_bytes = 0;
        std::vector<PendingResultSet> result_sets;
        bool aborted = false;
    };

    struct PreparedStatement {
        bool ok = false;
        std::string sql_template;
        std::string sql_sha256;
        ReasonCode fail_reason = ReasonCode::kFieldDecodeUnsupported;
    };

    void process_client();
    void process_server();
    void process_tls_buffer(bool from_client);
    void handle_startup_frame(const std::string& frame);
    void handle_frontend_frame(char type, const std::string& payload,
                               std::int64_t ts);
    void handle_backend_frame(char type, const std::string& payload,
                              std::int64_t ts);
    void handle_auth_request(const std::string& payload);
    void handle_error_response(const std::string& payload, bool during_auth);
    void handle_command_complete(const std::string& payload);
    void handle_row_description(const std::string& payload);
    void handle_data_row(const std::string& payload);
    void handle_ready_for_query(const std::string& payload);

    void queue_simple_query(const std::string& sql);
    void queue_extended_execute(const std::string& portal);
    void complete_current_statement(bool error);
    std::vector<Observation> flush_completed(bool truncated,
                                             ReasonCode trunc_reason,
                                             bool has_trunc_reason);
    Observation build_session_observation(std::int64_t ts) const;
    Observation build_statement_observation(const PendingStatement& stmt,
                                            bool truncated,
                                            ReasonCode trunc_reason,
                                            bool has_trunc_reason) const;
    Observation build_result_set_observation(
        const PendingStatement& stmt, const PendingResultSet& rs,
        bool truncated, ReasonCode trunc_reason,
        bool has_trunc_reason) const;

    static std::vector<std::string> split_top_level_statements(
        const std::string& sql, bool& ok);

    std::vector<ReasonCode> active_fault_reasons() const;
    void sanitize_text_fields(Observation& obs);
    bool has_fault() const noexcept;
    std::optional<ReasonCode> primary_fault_reason() const;
    void update_tls_faults();

    std::vector<std::uint8_t> client_buf_;
    std::vector<std::uint8_t> server_buf_;
    std::int64_t last_ts_ns_ = 0;

    bool malformed_ = false;
    bool cancelled_ = false;
    bool protocol_fault_ = false;
    bool capture_loss_ = false;
    bool gap_response_active_ = false;
    bool truncated_ = false;
    bool tls_reassembly_ = false;
    TlsStateMachine tls_;
    bool tls_mode_ = false;
    bool direct_tls_ = false;
    bool ssl_requested_ = false;
    bool ssl_reply_pending_ = false;
    bool ssl_negotiated_known_ = false;
    bool ssl_negotiated_ = false;
    bool ssl_accepted_wait_tls_ = false;
    bool startup_done_ = false;
    std::string protocol_version_;
    bool protocol_version_present_ = false;
    std::string database_;
    bool database_present_ = false;
    std::string username_;
    bool username_present_ = false;
    std::string application_name_;
    bool application_name_present_ = false;
    std::string client_encoding_;
    bool client_encoding_present_ = false;
    std::string server_version_;
    bool server_version_present_ = false;

    bool auth_ok_seen_ = false;
    bool auth_failed_seen_ = false;
    bool auth_mechanism_present_ = false;
    bool auth_mechanism_unknown_ = false;
    std::string auth_mechanism_;
    bool expect_sasl_initial_ = false;
    bool auth_result_known_ = false;
    bool auth_success_ = false;

    bool transaction_known_ = false;
    bool transaction_unknown_ = false;
    std::string transaction_status_;
    std::vector<std::vector<FieldCell>> session_error_blocks_;
    bool any_error_ = false;
    bool statement_error_seen_ = false;
    bool protocol_error_seen_ = false;

    bool copy_active_ = false;
    std::string copy_direction_;
    bool copy_any_seen_ = false;

    std::uint32_t statement_index_next_ = 0;
    std::deque<PendingStatement> pending_;
    std::deque<PendingStatement> completed_;
    std::deque<std::pair<char, std::string>> orphan_server_frames_;
    std::map<std::string, PreparedStatement> prepared_;
    std::map<std::string, std::string> portals_;

    bool finished_ = false;
    std::vector<Observation> out_;
    bool text_charset_unsupported_ = false;
    std::optional<ReasonCode> text_fault_reason_;
};

} // namespace xbits::db::postgresql
