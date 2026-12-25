// Reference Ascon-128 Permutation (p^12, 1 round/cycle, 320-bit state, 64-bit streaming)
// Strictly for apples-to-apples Lattice ECP5-85F nextpnr-ecp5 comparison vs. BDT-ARX v0.4.

`timescale 1ns/1ps

module ref_ascon128_stream (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        load_blk,
    input  wire        start,
    input  wire        read_out,
    input  wire [63:0] data_in,
    output wire [63:0] data_out,
    output wire        done
);
    reg [63:0] x0, x1, x2, x3, x4;
    reg [63:0] o0, o1, o2, o3, o4;
    reg [3:0]  rcnt;
    reg [2:0]  out_idx;
    reg        busy, done_r;
    assign done = done_r;

    function [63:0] rotr64;
        input [63:0] v; input integer s;
        begin rotr64 = (v >> s) | (v << (64 - s)); end
    endfunction

    // Round constant addition
    wire [7:0] rc = ((4'hf - rcnt) << 4) | rcnt;
    wire [63:0] c2 = x2 ^ {56'd0, rc};

    // Ascon 5-bit S-box (bitsliced across 64 lanes)
    wire [63:0] s0 = x0 ^ x4;
    wire [63:0] s2 = c2 ^ x1;
    wire [63:0] s4 = x4 ^ x3;

    wire [63:0] t0 = (~s0) & x1;
    wire [63:0] t1 = (~x1) & s2;
    wire [63:0] t2 = (~s2) & x3;
    wire [63:0] t3 = (~x3) & s4;
    wire [63:0] t4 = (~s4) & s0;

    wire [63:0] u0 = s0 ^ t1;
    wire [63:0] u1 = x1 ^ t2;
    wire [63:0] u2 = s2 ^ t3;
    wire [63:0] u3 = x3 ^ t4;
    wire [63:0] u4 = s4 ^ t0;

    wire [63:0] v1 = u1 ^ u0;
    wire [63:0] v0 = u0 ^ u4;
    wire [63:0] v3 = u3 ^ u2;
    wire [63:0] v2 = ~u2;
    wire [63:0] v4 = u4;

    // Linear diffusion layer
    wire [63:0] n0 = v0 ^ rotr64(v0, 19) ^ rotr64(v0, 28);
    wire [63:0] n1 = v1 ^ rotr64(v1, 61) ^ rotr64(v1, 39);
    wire [63:0] n2 = v2 ^ rotr64(v2, 1)  ^ rotr64(v2, 6);
    wire [63:0] n3 = v3 ^ rotr64(v3, 10) ^ rotr64(v3, 17);
    wire [63:0] n4 = v4 ^ rotr64(v4, 7)  ^ rotr64(v4, 41);

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            x0 <= 64'd0; x1 <= 64'd0; x2 <= 64'd0; x3 <= 64'd0; x4 <= 64'd0;
            o0 <= 64'd0; o1 <= 64'd0; o2 <= 64'd0; o3 <= 64'd0; o4 <= 64'd0;
            rcnt <= 4'd0; out_idx <= 3'd0; busy <= 1'b0; done_r <= 1'b0;
        end else begin
            done_r <= 1'b0;
            if (load_blk) begin
                x0 <= x1; x1 <= x2; x2 <= x3; x3 <= x4; x4 <= data_in;
            end
            if (start && !busy) begin
                rcnt <= 4'd0; busy <= 1'b1;
            end else if (busy) begin
                x0 <= n0; x1 <= n1; x2 <= n2; x3 <= n3; x4 <= n4;
                if (rcnt == 4'd11) begin
                    o0 <= n0; o1 <= n1; o2 <= n2; o3 <= n3; o4 <= n4;
                    out_idx <= 3'd0; busy <= 1'b0; done_r <= 1'b1;
                end else begin
                    rcnt <= rcnt + 4'd1;
                end
            end else if (read_out) begin
                out_idx <= (out_idx == 3'd4) ? 3'd0 : (out_idx + 3'd1);
            end
        end
    end

    assign data_out = (out_idx == 3'd0) ? o0 :
                      (out_idx == 3'd1) ? o1 :
                      (out_idx == 3'd2) ? o2 :
                      (out_idx == 3'd3) ? o3 : o4;
endmodule
