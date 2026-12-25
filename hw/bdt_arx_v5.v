// Synthesizable Verilog-2001 Core + 64-bit Streaming Wrapper: BDT-ARX v0.5 (Mix2)
//
// Fixes the full-round single-bit bounce trail break (2^-15 at R=16) found in v0.4
// by adding a 2-stage invertible 2-tap cross-pair XOR diffusion layer (pure LUTs +
// zero-gate wire shifts, ZERO extra adders, ZERO carry chains, ZERO muxes!):
//   Stage A (even -> odd):  b_odd[p]  = a[2p+1] ^ rotl(a[(2p+2)%8], 11) ^ rotl(a[(2p+4)%8], 23)
//   Stage B (odd  -> even): b_even[p] = a[2p]   ^ rotl(b[(2p+3)%8], 17) ^ rotl(b[(2p+5)%8], 37)
// Followed by fixed Hamiltonian 8-cycle pi_5: dst[(i + 5) % 8] = src[i].

`timescale 1ns/1ps

module bdt_arx_v5_round (
    input  wire [511:0] state_in,
    input  wire [255:0] key,
    input  wire [63:0]  rc,
    input  wire [1:0]   r_mod4,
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

    // Step 1: 4 parallel 2-operand ARX half-rounds with XOR key injection
    wire [63:0] s0 = (w_in[0] ^ rk0) + w_in[1];
    wire [63:0] s2 = (w_in[2] ^ rk1) + w_in[3];
    wire [63:0] s4 = (w_in[4] ^ rk2) + w_in[5];
    wire [63:0] s6 = (w_in[6] ^ rk3) + w_in[7];

    wire [63:0] a0 = rotl64(s0, 7);
    wire [63:0] a1 = rotl64(w_in[1] ^ s0, 13);
    wire [63:0] a2 = rotl64(s2, 19);
    wire [63:0] a3 = rotl64(w_in[3] ^ s2, 29);
    wire [63:0] a4 = rotl64(s4, 31);
    wire [63:0] a5 = rotl64(w_in[5] ^ s4, 43);
    wire [63:0] a6 = rotl64(s6, 41);
    wire [63:0] a7 = rotl64(w_in[7] ^ s6, 53);

    // Step 2, Stage A: even -> odd (2-tap cross-pair XOR, zero carry chains)
    wire [63:0] b1 = a1 ^ rotl64(a2, 11) ^ rotl64(a4, 23);
    wire [63:0] b3 = a3 ^ rotl64(a4, 11) ^ rotl64(a6, 23);
    wire [63:0] b5 = a5 ^ rotl64(a6, 11) ^ rotl64(a0, 23);
    wire [63:0] b7 = a7 ^ rotl64(a0, 11) ^ rotl64(a2, 23);

    // Step 2, Stage B: odd -> even (2-tap cross-pair XOR, zero carry chains)
    wire [63:0] b0 = a0 ^ rotl64(b3, 17) ^ rotl64(b5, 37);
    wire [63:0] b2 = a2 ^ rotl64(b5, 17) ^ rotl64(b7, 37);
    wire [63:0] b4 = a4 ^ rotl64(b7, 17) ^ rotl64(b1, 37);
    wire [63:0] b6 = a6 ^ rotl64(b1, 17) ^ rotl64(b3, 37);

    // Step 3: Fixed Hamiltonian 8-cycle: dst[(i + 5) % 8] = src[i] — ZERO gates, ZERO muxes!
    assign state_out = {b2, b1, b0, b7, b6, b5, b4, b3};
endmodule

module bdt_arx_v5_stream #(
    parameter integer ROUNDS = 16
)(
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
    reg [511:0] blk_reg;
    reg [511:0] state;
    reg [511:0] out_reg;
    reg [4:0]   rcnt;
    reg [2:0]   out_idx;
    reg         busy;
    reg         done_r;

    assign done = done_r;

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
    bdt_arx_v5_round u_round (
        .state_in (state),
        .key      (key_reg),
        .rc       (rc),
        .r_mod4   (rcnt[1:0]),
        .state_out(round_out)
    );

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            key_reg <= 256'd0;
            blk_reg <= 512'd0;
            state   <= 512'd0;
            out_reg <= 512'd0;
            rcnt    <= 5'd0;
            out_idx <= 3'd0;
            busy    <= 1'b0;
            done_r  <= 1'b0;
        end else begin
            done_r <= 1'b0;
            if (load_key) key_reg <= {data_in, key_reg[255:64]};
            if (load_blk) blk_reg <= {data_in, blk_reg[511:64]};
            if (start && !busy) begin
                state <= blk_reg;
                rcnt  <= 5'd0;
                busy  <= 1'b1;
            end else if (busy) begin
                state <= round_out;
                if (rcnt == ROUNDS - 1) begin
                    out_reg <= round_out;
                    out_idx <= 3'd0;
                    busy    <= 1'b0;
                    done_r  <= 1'b1;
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
