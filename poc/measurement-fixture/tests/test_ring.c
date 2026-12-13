#include "tests.h"

#include "../src/fixture.h"

#include <stdlib.h>

#define TEST_BLOCK_SIZE 4096u

static struct tpacket_block_desc *init_block(unsigned char *buffer, size_t size,
                                             uint32_t packets,
                                             uint32_t first_offset)
{
    struct tpacket_block_desc *block = (struct tpacket_block_desc *)buffer;
    memset(buffer, 0, size);
    block->hdr.bh1.block_status = TP_STATUS_USER;
    block->hdr.bh1.num_pkts = packets;
    block->hdr.bh1.offset_to_first_pkt = first_offset;
    block->hdr.bh1.blk_len = (unsigned int)size;
    return block;
}

static void set_frame(unsigned char *buffer, size_t offset, uint32_t length,
                      uint32_t next_offset)
{
    struct tpacket3_hdr *header =
        (struct tpacket3_hdr *)(buffer + offset);
    header->tp_len = length;
    header->tp_next_offset = next_offset;
}

static void test_walk_three_frames(void)
{
    unsigned char *buffer = malloc(TEST_BLOCK_SIZE);
    struct block_scan scan;
    size_t first = TPACKET3_HDRLEN;
    size_t stride = TPACKET_ALIGN(TPACKET3_HDRLEN + 60u);

    CHECK(buffer != NULL);
    init_block(buffer, TEST_BLOCK_SIZE, 3, (uint32_t)first);
    set_frame(buffer, first, 60, (uint32_t)stride);
    set_frame(buffer, first + stride, 60, (uint32_t)stride);
    set_frame(buffer, first + 2 * stride, 60, 0);

    CHECK_EQ_U64(ring_scan_block(buffer, TEST_BLOCK_SIZE, &scan), 0);
    CHECK_EQ_U64(scan.frames, 3);
    CHECK_EQ_U64(scan.bytes, 180);
    CHECK_EQ_U64(scan.truncated, 0);
    free(buffer);
}

static void test_walk_empty_and_malformed(void)
{
    unsigned char *buffer = malloc(TEST_BLOCK_SIZE);
    struct block_scan scan;
    size_t first = TPACKET3_HDRLEN;
    size_t stride = TPACKET_ALIGN(TPACKET3_HDRLEN + 60u);

    CHECK(buffer != NULL);

    init_block(buffer, TEST_BLOCK_SIZE, 0, (uint32_t)first);
    CHECK_EQ_U64(ring_scan_block(buffer, TEST_BLOCK_SIZE, &scan), 0);
    CHECK_EQ_U64(scan.frames, 0);
    CHECK_EQ_U64(scan.bytes, 0);
    CHECK_EQ_U64(scan.truncated, 0);

    /* num_pkts promises two frames but the first one is already the last. */
    init_block(buffer, TEST_BLOCK_SIZE, 2, (uint32_t)first);
    set_frame(buffer, first, 60, 0);
    CHECK_EQ_U64(ring_scan_block(buffer, TEST_BLOCK_SIZE, &scan), 0);
    CHECK_EQ_U64(scan.frames, 1);
    CHECK_EQ_U64(scan.bytes, 60);
    CHECK_EQ_U64(scan.truncated, 1);

    /* next offset points outside the block. */
    init_block(buffer, TEST_BLOCK_SIZE, 2, (uint32_t)first);
    set_frame(buffer, first, 60, (uint32_t)TEST_BLOCK_SIZE);
    CHECK_EQ_U64(ring_scan_block(buffer, TEST_BLOCK_SIZE, &scan), 0);
    CHECK_EQ_U64(scan.frames, 1);
    CHECK_EQ_U64(scan.truncated, 1);

    /* next offset smaller than a header is invalid. */
    init_block(buffer, TEST_BLOCK_SIZE, 2, (uint32_t)first);
    set_frame(buffer, first, 60, 8);
    CHECK_EQ_U64(ring_scan_block(buffer, TEST_BLOCK_SIZE, &scan), 0);
    CHECK_EQ_U64(scan.frames, 1);
    CHECK_EQ_U64(scan.truncated, 1);

    /* blk_len shrinks the usable window below one header. */
    init_block(buffer, TEST_BLOCK_SIZE, 1, (uint32_t)first);
    struct tpacket_block_desc *block = (struct tpacket_block_desc *)buffer;
    block->hdr.bh1.blk_len = (uint32_t)(first + 10);
    CHECK_EQ_U64(ring_scan_block(buffer, TEST_BLOCK_SIZE, &scan), 0);
    CHECK_EQ_U64(scan.frames, 0);
    CHECK_EQ_U64(scan.truncated, 1);

    /* offset_to_first_pkt outside the block is truncated, not read. */
    init_block(buffer, TEST_BLOCK_SIZE, 1, (uint32_t)TEST_BLOCK_SIZE - 4);
    CHECK_EQ_U64(ring_scan_block(buffer, TEST_BLOCK_SIZE, &scan), 0);
    CHECK_EQ_U64(scan.frames, 0);
    CHECK_EQ_U64(scan.truncated, 1);

    /* A two-frame walk with the last next_offset zero terminates cleanly. */
    init_block(buffer, TEST_BLOCK_SIZE, 2, (uint32_t)first);
    set_frame(buffer, first, 60, (uint32_t)stride);
    set_frame(buffer, first + stride, 60, 0);
    CHECK_EQ_U64(ring_scan_block(buffer, TEST_BLOCK_SIZE, &scan), 0);
    CHECK_EQ_U64(scan.frames, 2);
    CHECK_EQ_U64(scan.bytes, 120);
    CHECK_EQ_U64(scan.truncated, 0);

    CHECK(ring_scan_block(buffer, 8, &scan) != 0);
    CHECK(ring_scan_block(NULL, TEST_BLOCK_SIZE, &scan) != 0);
    CHECK(ring_scan_block(buffer, TEST_BLOCK_SIZE, NULL) != 0);
    free(buffer);
}

void test_ring(void)
{
    test_walk_three_frames();
    test_walk_empty_and_malformed();
}
