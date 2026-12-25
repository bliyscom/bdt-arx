// Synthesizable Verilog-2001 Core + 64-bit Streaming Wrapper: BDT-ARX v0.3
//
// Zero lookup tables, zero S-boxes, ZERO key-dependent permutation muxes (pure wiring!),
// zero weak-key classes. Dual rotations (ROTS1 + ROTS2) are zero-gate wiring.

`timescale 1ns/1ps

module bdt_arx_v3_round (
    input  wire [511:0] state_in,
    input  wire [255:0] key,
    input  wire [63:0]  rc,
    input  wire [1:0]   r_mod4,
    input  wire [1:0]   twist_mode, // r mod 3 in {0,1,2}
    output wire [511:0] state_out
);
    wire [63:0] w_in [0:7];
    wire [63:0] k_in [0:3];
    genvar g;
    generate
        for (g = 0; g < 8; g = g + 1) begin : unpack_w
            assign w_in[g] = state_in[g*64 +: 64];
        end
        for (g = 0; g < 4; g = g + 1) begin : unpack_k
            assign k_in[g] = key[g*64 +: 64];
        end
    endgenerate

    function [63:0] rotl64;
        input [63:0] x;
        input integer sh;
        begin
            rotl64 = (x << sh) | (x >> (64 - sh));
        end
    endfunction

    wire [63:0] rk0 = k_in[r_mod4]                + rc;
    wire [63:0] rk1 = k_in[(r_mod4 + 2'd1) & 2'd3] + rotl64(rc, 17);
    wire [63:0] rk2 = k_in[(r_mod4 + 2'd2) & 2'd3] + rotl64(rc, 31);
    wire [63:0] rk3 = k_in[(r_mod4 + 2'd3) & 2'd3] + rotl64(rc, 47);

    wire [63:0] s0 = w_in[0] + w_in[1] + rk0;
    wire [63:0] s2 = w_in[2] + w_in[3] + rk1;
    wire [63:0] s4 = w_in[4] + w_in[5] + rk2;
    wire [63:0] s6 = w_in[6] + w_in[7] + rk3;

    wire [63:0] a1 = rotl64(w_in[1] ^ s0, 13);
    wire [63:0] a3 = rotl64(w_in[3] ^ s2, 29);
    wire [63:0] a5 = rotl64(w_in[5] ^ s4, 43);
    wire [63:0] a7 = rotl64(w_in[7] ^ s6, 53);

    // Zero-gate even-lane rotations (ROTS2) break carry-free MSB (2^63) weight-0 persistence
    wire [63:0] a0 = rotl64(s0, 7);
    wire [63:0] a2 = rotl64(s2, 19);
    wire [63:0] a4 = rotl64(s4, 31);
    wire [63:0] a6 = rotl64(s6, 41);

    // Compact 3:1 deterministic cross-half double-twist (zero key dependence, full connectivity)
    reg [63:0] o0, o1, o2, o3, o4, o5, o6, o7;
    always @(*) begin
        case (twist_mode)
            2'd0: begin // M0: [0,1,5,4], [2,3,7,6]
                o0 = a4; o4 = a5; o5 = a1; o1 = a0;
                o2 = a6; o6 = a7; o7 = a3; o3 = a2;
            end
            2'd1: begin // M1: [0,2,6,4], [1,3,7,5]
                o0 = a4; o4 = a6; o6 = a2; o2 = a0;
                o1 = a5; o5 = a7; o7 = a3; o3 = a1;
            end
            default: begin // M2: [0,3,5,6], [1,2,4,7]
                o0 = a6; o6 = a5; o5 = a3; o3 = a0;
                o1 = a7; o7 = a4; o4 = a2; o2 = a1;
            end
        endcase
    end

    assign state_out = {o7, o6, o5, o4, o3, o2, o1, o0};
endmodule

module bdt_arx_v3_core #(
    parameter integer ROUNDS = 16
)(
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire [511:0] block_in,
    input  wire [255:0] key,
    output reg  [511:0] block_out,
    output reg          done
);
    reg [511:0] state;
    reg [4:0]   rcnt;
    reg [1:0]   mod3;
    reg         busy;

    reg [63:0] rc;
    always @(*) begin
        case (rcnt)
            5'd0:  rc = 64'h6A09E667F3BCC908;
            5'd1:  rc = 64'hBB67AE8584CAA73B;
            5'd2:  rc = 64'h3C6EF372FE94F82B;
            5'd3:  rc = 64'hA54FF53A5F1D36F1;
            5'd4:  rc = 64'h510E527FADE682D1;
            5'd5:  rc = 64'h9B05688C2B3E6C1F;
            5'd6:  rc = 64'h1F83D9ABFB41BD6B;
            5'd7:  rc = 64'h5BE0CD19137E2179;
            5'd8:  rc = 64'h428A2F98D728AE22;
            5'd9:  rc = 64'h7137449123EF65CD;
            5'd10: rc = 64'hB5C0FBCFEC4D3B2F;
            5'd11: rc = 64'hE9B5DBA58189DBBC;
            5'd12: rc = 64'h3956C25BF348B538;
            5'd13: rc = 64'h59F111F1B605D019;
            5'd14: rc = 64'h923F82A4AF194F9B;
            5'd15: rc = 64'hAB1C5ED5DA6D8118;
            5'd16: rc = 64'hD807AA98A3030242;
            5'd17: rc = 64'h12835B0145706FBE;
            5'd18: rc = 64'h243185BE4EE4B28C;
            5'd19: rc = 64'h550C7DC3D5FFB4E2;
            default: rc = 64'h6A09E667F3BCC908;
        endcase
    end

    wire [511:0] round_out;
    bdt_arx_v3_round u_round (
        .state_in  (state),
        .key       (key),
        .rc        (rc),
        .r_mod4    (rcnt[1:0]),
        .twist_mode(mod3),
        .state_out (round_out)
    );

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state     <= 512'd0;
            block_out <= 512'd0;
            rcnt      <= 5'd0;
            mod3      <= 2'd0;
            busy      <= 1'b0;
            done      <= 1'b0;
        end else begin
            done <= 1'b0;
            if (start && !busy) begin
                state <= block_in;
                rcnt  <= 5'd0;
                mod3  <= 2'd0;
                busy  <= 1'b1;
            end else if (busy) begin
                state <= round_out;
                if (rcnt == ROUNDS - 1) begin
                    block_out <= round_out;
                    busy      <= 1'b0;
                    done      <= 1'b1;
                end else begin
                    rcnt <= rcnt + 5'd1;
                    mod3 <= (mod3 == 2'd2) ? 2'd0 : (mod3 + 2'd1);
                end
            end
        end
    end
endmodule

// FPGA-pin-friendly 64-bit streaming wrapper (~140 I/O pins instead of 1,284!)
module bdt_arx_v3_stream #(
    parameter integer ROUNDS = 16
)(
    input  wire        clk,
    input  wire        rst_n,
    input  wire        load_key,   // shift 64b into key[255:0] (4 cycles)
    input  wire        load_blk,   // shift 64b into blk[511:0] (8 cycles)
    input  wire        start,
    input  wire        read_out,   // shift 64b out of block_out[511:0] (8 cycles)
    input  wire [63:0] data_in,
    output wire [63:0] data_out,
    output wire        done
);
    reg [255:0] key_reg;
    reg [511:0] blk_reg;
    reg [2:0]   out_idx;
    wire [511:0] core_out;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            key_reg <= 256'd0;
            blk_reg <= 512'd0;
            out_idx <= 3'd0;
        end else begin
            if (load_key) key_reg <= {data_in, key_reg[255:64]};
            if (load_blk) blk_reg <= {data_in, blk_reg[511:64]};
            if (done)     out_idx <= 3'd0;
            else if (read_out) out_idx <= out_idx + 3'd1;
        end
    end

    bdt_arx_v3_core #(.ROUNDS(ROUNDS)) u_core (
        .clk      (clk),
        .rst_n    (rst_n),
        .start    (start),
        .block_in (blk_reg),
        .key      (key_reg),
        .block_out(core_out),
        .done     (done)
    );

    assign data_out = core_out[out_idx*64 +: 64];
endmodule
