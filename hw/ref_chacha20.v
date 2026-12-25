// Reference RFC 8439 ChaCha20 Iterative Core (64-bit streaming interface, 135 pins)
// Strictly for apples-to-apples Lattice ECP5-85F nextpnr-ecp5 comparison vs. BDT-ARX v0.4.
// Executes 4 parallel quarter-rounds per cycle (20 round cycles + 1 load = 21 cycles/64B).
// Verified bit-for-bit against RFC 8439 Section 2.3.2 test vector in hw/tb_verify_all.v.

`timescale 1ns/1ps

module ref_chacha20_qr (
    input  wire [31:0] a, b, c, d,
    output wire [31:0] ao, bo, co, do_
);
    function [31:0] rotl32;
        input [31:0] x; input integer s;
        begin rotl32 = (x << s) | (x >> (32 - s)); end
    endfunction

    wire [31:0] a1 = a + b;
    wire [31:0] d1 = rotl32(d ^ a1, 16);
    wire [31:0] c1 = c + d1;
    wire [31:0] b1 = rotl32(b ^ c1, 12);
    wire [31:0] a2 = a1 + b1;
    wire [31:0] d2 = rotl32(d1 ^ a2, 8);
    wire [31:0] c2 = c1 + d2;
    wire [31:0] b2 = rotl32(b1 ^ c2, 7);

    assign ao = a2; assign bo = b2; assign co = c2; assign do_ = d2;
endmodule

module ref_chacha20_stream (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        load_key,
    input  wire        load_blk,
    input  wire        start,
    input  wire        read_out,
    input  wire [63:0] data_in,
    output wire [63:0] data_out,
    output wire        done
);
    reg [255:0] key_reg;
    reg [255:0] blk_reg; // [127:0] = constants, [255:128] = counter + 96-bit nonce
    reg [31:0]  x [0:15];
    reg [511:0] out_reg;
    reg [4:0]   rcnt;
    reg [2:0]   out_idx;
    reg         busy, done_r;
    assign done = done_r;

    wire is_diag = rcnt[0];
    wire [31:0] qa0, qb0, qc0, qd0, qa1, qb1, qc1, qd1, qa2, qb2, qc2, qd2, qa3, qb3, qc3, qd3;

    ref_chacha20_qr u_q0 (.a(x[0]), .b(is_diag ? x[5] : x[4]), .c(is_diag ? x[10] : x[8]),  .d(is_diag ? x[15] : x[12]), .ao(qa0), .bo(qb0), .co(qc0), .do_(qd0));
    ref_chacha20_qr u_q1 (.a(x[1]), .b(is_diag ? x[6] : x[5]), .c(is_diag ? x[11] : x[9]),  .d(is_diag ? x[12] : x[13]), .ao(qa1), .bo(qb1), .co(qc1), .do_(qd1));
    ref_chacha20_qr u_q2 (.a(x[2]), .b(is_diag ? x[7] : x[6]), .c(is_diag ? x[8]  : x[10]), .d(is_diag ? x[13] : x[14]), .ao(qa2), .bo(qb2), .co(qc2), .do_(qd2));
    ref_chacha20_qr u_q3 (.a(x[3]), .b(is_diag ? x[4] : x[7]), .c(is_diag ? x[9]  : x[11]), .d(is_diag ? x[14] : x[15]), .ao(qa3), .bo(qb3), .co(qc3), .do_(qd3));

    // Initial state words for true RFC 8439 feedforward on round 19
    wire [31:0] init_w [0:15];
    genvar g;
    generate
        for (g = 0; g < 4; g = g + 1) begin : init_c
            assign init_w[g]    = blk_reg[g*32 +: 32];
            assign init_w[12+g] = blk_reg[(4+g)*32 +: 32];
        end
        for (g = 0; g < 8; g = g + 1) begin : init_k
            assign init_w[4+g]  = key_reg[g*32 +: 32];
        end
    endgenerate

    integer i;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            key_reg <= 256'd0; blk_reg <= 256'd0; out_reg <= 512'd0;
            rcnt <= 5'd0; out_idx <= 3'd0; busy <= 1'b0; done_r <= 1'b0;
            for (i = 0; i < 16; i = i + 1) x[i] <= 32'd0;
        end else begin
            done_r <= 1'b0;
            if (load_key) key_reg <= {data_in, key_reg[255:64]};
            if (load_blk) blk_reg <= {data_in, blk_reg[255:64]};
            if (start && !busy) begin
                for (i = 0; i < 16; i = i + 1) x[i] <= init_w[i];
                rcnt <= 5'd0; busy <= 1'b1;
            end else if (busy) begin
                x[0] <= qa0; x[1] <= qa1; x[2] <= qa2; x[3] <= qa3;
                if (!is_diag) begin
                    x[4]  <= qb0; x[5]  <= qb1; x[6]  <= qb2; x[7]  <= qb3;
                    x[8]  <= qc0; x[9]  <= qc1; x[10] <= qc2; x[11] <= qc3;
                    x[12] <= qd0; x[13] <= qd1; x[14] <= qd2; x[15] <= qd3;
                end else begin
                    x[5]  <= qb0; x[6]  <= qb1; x[7]  <= qb2; x[4]  <= qb3;
                    x[10] <= qc0; x[11] <= qc1; x[8]  <= qc2; x[9]  <= qc3;
                    x[15] <= qd0; x[12] <= qd1; x[13] <= qd2; x[14] <= qd3;
                end
                if (rcnt == 5'd19) begin
                    // rcnt=19 is always a diagonal round (is_diag == 1); add true round-19 outputs!
                    out_reg[0*32  +: 32] <= qa0 + init_w[0];
                    out_reg[1*32  +: 32] <= qa1 + init_w[1];
                    out_reg[2*32  +: 32] <= qa2 + init_w[2];
                    out_reg[3*32  +: 32] <= qa3 + init_w[3];
                    out_reg[4*32  +: 32] <= qb3 + init_w[4];
                    out_reg[5*32  +: 32] <= qb0 + init_w[5];
                    out_reg[6*32  +: 32] <= qb1 + init_w[6];
                    out_reg[7*32  +: 32] <= qb2 + init_w[7];
                    out_reg[8*32  +: 32] <= qc2 + init_w[8];
                    out_reg[9*32  +: 32] <= qc3 + init_w[9];
                    out_reg[10*32 +: 32] <= qc0 + init_w[10];
                    out_reg[11*32 +: 32] <= qc1 + init_w[11];
                    out_reg[12*32 +: 32] <= qd1 + init_w[12];
                    out_reg[13*32 +: 32] <= qd2 + init_w[13];
                    out_reg[14*32 +: 32] <= qd3 + init_w[14];
                    out_reg[15*32 +: 32] <= qd0 + init_w[15];
                    out_idx <= 3'd0; busy <= 1'b0; done_r <= 1'b1;
                end else begin
                    rcnt <= rcnt + 5'd1;
                end
            end else if (read_out) begin
                out_idx <= out_idx + 3'd1;
            end
        end
    end

    assign data_out = out_reg[out_idx*64 +: 64];
endmodule
