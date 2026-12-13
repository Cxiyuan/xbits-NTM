#include "fixture.h"

#include <string.h>

/*
 * Walk the frame headers of one TPACKET_V3 block and add up real frame lengths.
 * This is the only place ring memory is touched; it does not parse the frames,
 * copy them, or keep them. Every bound is checked because a malformed or
 * truncated block must be reported, not read past.
 *
 * The last frame of a block normally has tp_next_offset == 0. If the block is
 * still being filled or a header claims to point outside the block, the scan
 * stops and sets truncated. That is also how a wrapped/overrun block shows up.
 */
int ring_scan_block(const void *block, size_t block_size,
                    struct block_scan *out)
{
    const struct tpacket_block_desc *descriptor;
    size_t limit;
    size_t offset;
    uint32_t packet_count;

    if (block == NULL || out == NULL ||
        block_size < sizeof(struct tpacket_block_desc)) {
        return -1;
    }
    memset(out, 0, sizeof *out);
    descriptor = (const struct tpacket_block_desc *)block;
    limit = block_size;
    if (descriptor->hdr.bh1.blk_len > 0 &&
        descriptor->hdr.bh1.blk_len < limit) {
        limit = descriptor->hdr.bh1.blk_len;
    }
    packet_count = descriptor->hdr.bh1.num_pkts;
    offset = descriptor->hdr.bh1.offset_to_first_pkt;

    for (uint32_t i = 0; i < packet_count; i++) {
        const struct tpacket3_hdr *header;
        size_t next;

        if (offset > limit || limit - offset < TPACKET3_HDRLEN) {
            out->truncated = true;
            break;
        }
        header = (const struct tpacket3_hdr *)(
            (const unsigned char *)block + offset);
        out->frames += 1;
        out->bytes += header->tp_len;

        if (header->tp_next_offset == 0) {
            if (i + 1u < packet_count) {
                out->truncated = true;
            }
            break;
        }
        if (header->tp_next_offset < TPACKET3_HDRLEN ||
            (size_t)header->tp_next_offset > limit - offset) {
            out->truncated = true;
            break;
        }
        next = offset + header->tp_next_offset;
        if (next >= limit) {
            out->truncated = true;
            break;
        }
        offset = next;
    }
    return 0;
}
