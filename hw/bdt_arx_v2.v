// Synthesizable Verilog-2001 Core: BDT-ARX v0.2 (64B = 8 x 64-bit, 256-bit key)
//
// Zero lookup tables, zero S-boxes, constant-time by construction.
// All 16 exact 2x2x2 cube 4-cycle permutations are pure wiring in silicon.

`timescale 1ns/1ps

module bdt_arx_v2_round (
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

    // Parallel ARX half-rounds (bit rotations are zero-gate wiring)
    wire [63:0] a0 = w_in[0] + w_in[1] + rk0;
    wire [63:0] a2 = w_in[2] + w_in[3] + rk1;
    wire [63:0] a4 = w_in[4] + w_in[5] + rk2;
    wire [63:0] a6 = w_in[6] + w_in[7] + rk3;

    wire [63:0] a1 = rotl64(w_in[1] ^ a0, 13);
    wire [63:0] a3 = rotl64(w_in[3] ^ a2, 29);
    wire [63:0] a5 = rotl64(w_in[5] ^ a4, 43);
    wire [63:0] a7 = rotl64(w_in[7] ^ a6, 53);

    // Exact 16-move 2x2x2 cube 4-cycle permutation mux (pure wiring per move)
    wire [3:0] sel = (rk0[3:0] ^ rc[3:0]);
    reg [63:0] o0, o1, o2, o3, o4, o5, o6, o7;
    always @(*) begin
        o0 = a0; o1 = a1; o2 = a2; o3 = a3;
        o4 = a4; o5 = a5; o6 = a6; o7 = a7;
        case (sel)
            4'd0:  begin o0 = a2; o2 = a3; o3 = a1; o1 = a0; end // [0,1,3,2]
            4'd1:  begin o2 = a0; o0 = a1; o1 = a3; o3 = a2; end // [2,3,1,0]
            4'd2:  begin o4 = a6; o6 = a7; o7 = a5; o5 = a4; end // [4,5,7,6]
            4'd3:  begin o6 = a4; o4 = a5; o5 = a7; o7 = a6; end // [6,7,5,4]
            4'd4:  begin o0 = a4; o4 = a5; o5 = a1; o1 = a0; end // [0,1,5,4]
            4'd5:  begin o4 = a0; o0 = a1; o1 = a5; o5 = a4; end // [4,5,1,0]
            4'd6:  begin o2 = a6; o6 = a7; o7 = a3; o3 = a2; end // [2,3,7,6]
            4'd7:  begin o6 = a2; o2 = a3; o3 = a7; o7 = a6; end // [6,7,3,2]
            4'd8:  begin o0 = a4; o4 = a6; o6 = a2; o2 = a0; end // [0,2,6,4]
            4'd9:  begin o4 = a0; o0 = a2; o2 = a6; o6 = a4; end // [4,6,2,0]
            4'd10: begin o1 = a5; o5 = a7; o7 = a3; o3 = a1; end // [1,3,7,5]
            4'd11: begin o5 = a1; o1 = a3; o3 = a7; o7 = a5; end // [5,7,3,1]
            4'd12: begin o0 = a6; o6 = a5; o5 = a3; o3 = a0; end // [0,3,5,6]
            4'd13: begin o6 = a0; o0 = a3; o3 = a5; o5 = a6; end // [6,5,3,0]
            4'd14: begin o1 = a7; o7 = a4; o4 = a2; o2 = a1; end // [1,2,4,7]
            4'd15: begin o7 = a1; o1 = a2; o2 = a4; o4 = a7; end // [7,4,2,1]
        endcase
    end

    assign state_out = {o7, o6, o5, o4, o3, o2, o1, o0};
endmodule

module bdt_arx_v2_core #(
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
    bdt_arx_v2_round u_round (
        .state_in (state),
        .key      (key),
        .rc       (rc),
        .r_mod4   (rcnt[1:0]),
        .state_out(round_out)
    );

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state     <= 512'd0;
            block_out <= 512'd0;
            rcnt      <= 5'd0;
            busy      <= 1'b0;
            done      <= 1'b0;
        end else begin
            done <= 1'b0;
            if (start && !busy) begin
                state <= block_in;
                rcnt  <= 5'd0;
                busy  <= 1'b1;
            end else if (busy) begin
                state <= round_out;
                if (rcnt == ROUNDS - 1) begin
                    block_out <= round_out;
                    busy      <= 1'b0;
                    done      <= 1'b1;
                end else begin
                    rcnt <= rcnt + 5'd1;
                end
            end
        end
    end
endmodule
