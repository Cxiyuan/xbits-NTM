/*
 * Pure flow-lifecycle and classification-decision helpers shared by the nDPI
 * exporter and its CI unit test (no libndpi dependency).
 */
#ifndef XBITS_FLOW_LIFECYCLE_H
#define XBITS_FLOW_LIFECYCLE_H

#include <stdint.h>

struct xbits_tcp_lifecycle {
    uint8_t fin_src;
    uint8_t fin_dst;
    uint8_t rst_seen;
    uint8_t closed;
};

static inline int xbits_tcp_lifecycle_note(struct xbits_tcp_lifecycle *state,
                                           int from_initiator,
                                           int fin,
                                           int rst) {
    if (state->closed) {
        return 0;
    }
    if (rst) {
        state->rst_seen = 1;
    }
    if (fin) {
        if (from_initiator) {
            state->fin_src = 1;
        } else {
            state->fin_dst = 1;
        }
    }
    if (state->rst_seen || (state->fin_src && state->fin_dst)) {
        state->closed = 1;
        return 1;
    }
    return 0;
}

static inline int xbits_classification_is_unknown(uint16_t proto_id,
                                                  int state_classified,
                                                  int confidence_unknown) {
    return proto_id == 0 || !state_classified || confidence_unknown;
}

#endif
