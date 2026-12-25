// Bit-exact functional verification testbench for ALL 3 streaming RTL cores:
//   1. bdt_arx_v4_stream   vs. Rust/Python KAT-0 & KAT-1 (R=16)
//   2. ref_chacha20_stream vs. Official RFC 8439 Section 2.3.2 test vector
//   3. ref_ascon128_stream vs. Official Ascon-128 p^12(0) and p^12(0,1,2,3,4)
//
// All inputs driven on negedge clk to eliminate posedge sampling race conditions.

`timescale 1ns/1ps

module tb_verify_all;
    reg clk = 0;
    always #5 clk = ~clk;

    reg rst_n = 0;
    integer fails = 0;
    integer i;

    reg v5_lk = 0, v5_lb = 0, v5_st = 0, v5_ro = 0;
    reg [63:0] v5_in = 0;
    wire [63:0] v5_out;
    wire v5_done;
    bdt_arx_v5_stream #(.ROUNDS(16)) u_v5 (
        .clk(clk), .rst_n(rst_n), .load_key(v5_lk), .load_blk(v5_lb),
        .start(v5_st), .read_out(v5_ro), .data_in(v5_in), .data_out(v5_out), .done(v5_done)
    );

    reg v4_lk = 0, v4_lb = 0, v4_st = 0, v4_ro = 0;
    reg [63:0] v4_in = 0;
    wire [63:0] v4_out;
    wire v4_done;
    bdt_arx_v4_stream #(.ROUNDS(16)) u_v4 (
        .clk(clk), .rst_n(rst_n), .load_key(v4_lk), .load_blk(v4_lb),
        .start(v4_st), .read_out(v4_ro), .data_in(v4_in), .data_out(v4_out), .done(v4_done)
    );

    reg cc_lk = 0, cc_lb = 0, cc_st = 0, cc_ro = 0;
    reg [63:0] cc_in = 0;
    wire [63:0] cc_out;
    wire cc_done;
    ref_chacha20_stream u_cc (
        .clk(clk), .rst_n(rst_n), .load_key(cc_lk), .load_blk(cc_lb),
        .start(cc_st), .read_out(cc_ro), .data_in(cc_in), .data_out(cc_out), .done(cc_done)
    );

    reg as_lb = 0, as_st = 0, as_ro = 0;
    reg [63:0] as_in = 0;
    wire [63:0] as_out;
    wire as_done;
    ref_ascon128_stream u_as (
        .clk(clk), .rst_n(rst_n), .load_blk(as_lb),
        .start(as_st), .read_out(as_ro), .data_in(as_in), .data_out(as_out), .done(as_done)
    );

    task check64;
        input [255:0] label;
        input [63:0] got;
        input [63:0] exp;
        begin
            if (got !== exp) begin
                $display("FAIL %s: got=%016x exp=%016x", label, got, exp);
                fails = fails + 1;
            end
        end
    endtask

    reg [63:0] v5_exp0 [0:7];
    reg [63:0] v5_exp1 [0:7];
    reg [63:0] v4_exp0 [0:7];
    reg [63:0] v4_exp1 [0:7];
    reg [63:0] v4_k1   [0:3];
    reg [63:0] cc_exp  [0:7];
    reg [63:0] as_exp0 [0:4];
    reg [63:0] as_exp1 [0:4];

    initial begin
        v5_exp0[0] = 64'h4613bc4a77b4d8c9; v5_exp0[1] = 64'hb501235938d637f1;
        v5_exp0[2] = 64'h53f2d6f050e743dd; v5_exp0[3] = 64'h2acc141032f2b7eb;
        v5_exp0[4] = 64'hd6e898e691e570e0; v5_exp0[5] = 64'he3101ab75e65ec90;
        v5_exp0[6] = 64'h67a12bad751d7d4d; v5_exp0[7] = 64'h62c018505df29c9f;

        v5_exp1[0] = 64'hec7aea460fc4a9b8; v5_exp1[1] = 64'hb6e1e50f841b6962;
        v5_exp1[2] = 64'h4e548b42a5e69811; v5_exp1[3] = 64'h0c0a54f88810c5ec;
        v5_exp1[4] = 64'h09dbbb22d5279553; v5_exp1[5] = 64'h638b169d75a246ab;
        v5_exp1[6] = 64'h667fba8e01eab3ab; v5_exp1[7] = 64'h00026d79998bf3a8;

        v4_exp0[0] = 64'hc4cfa3ace1e3fd58; v4_exp0[1] = 64'hfe9143bb49e7af0f;
        v4_exp0[2] = 64'hf4f61a54f38105b0; v4_exp0[3] = 64'hc785d02ecbe2f7b4;
        v4_exp0[4] = 64'h543829e8764d98b0; v4_exp0[5] = 64'hb704d3e4f1ba1878;
        v4_exp0[6] = 64'h211fcb1a29e2251d; v4_exp0[7] = 64'hb9caaa9415e0fbe8;

        v4_k1[0] = 64'hdeadbeefcafebabe; v4_k1[1] = 64'h0123456789abcdef;
        v4_k1[2] = 64'hfedcba9876543210; v4_k1[3] = 64'ha5a55a5a13579bdf;
        v4_exp1[0] = 64'h04d849c988658f0f; v4_exp1[1] = 64'h11113531ea9a3de6;
        v4_exp1[2] = 64'h35c4775b66b88c26; v4_exp1[3] = 64'h2c0f44ae91397899;
        v4_exp1[4] = 64'hd8b879eae5d6e6e7; v4_exp1[5] = 64'h5697e027479df372;
        v4_exp1[6] = 64'h7e926d316e622808; v4_exp1[7] = 64'h730800de3ae1da73;

        cc_exp[0] = 64'h15593bd1_e4e7f110; cc_exp[1] = 64'hc47120a3_1fdd0f50;
        cc_exp[2] = 64'h0368c033_c7f4d1c7; cc_exp[3] = 64'h4e6cd4c3_9aaa2204;
        cc_exp[4] = 64'h09aa9f07_466482d2; cc_exp[5] = 64'ha2028bd9_05d7c214;
        cc_exp[6] = 64'hb94e16de_d19c12b5; cc_exp[7] = 64'h4e3c50a2_e883d0cb;

        as_exp0[0] = 64'h78ea7ae5cfebb108; as_exp0[1] = 64'h9b9bfb8513b560f7;
        as_exp0[2] = 64'h6937f83e03d11a50; as_exp0[3] = 64'h3fe53f36f2c1178c;
        as_exp0[4] = 64'h045d648e4def12c9;

        as_exp1[0] = 64'h5b1a32e040646cc6; as_exp1[1] = 64'h7a65613da39b3e2e;
        as_exp1[2] = 64'h721167c891f66c2f; as_exp1[3] = 64'h32c85b9b604cad70;
        as_exp1[4] = 64'hf384fd3c21f6c615;

        repeat (3) @(negedge clk);
        rst_n = 1;

        // --- Test 0a: BDT-ARX v0.5 KAT-0 ---
        for (i = 0; i < 4; i = i + 1) begin @(negedge clk); v5_lk = 1; v5_in = 64'd0; end
        @(negedge clk); v5_lk = 0;
        for (i = 0; i < 8; i = i + 1) begin @(negedge clk); v5_lb = 1; v5_in = 64'd0; end
        @(negedge clk); v5_lb = 0; v5_st = 1;
        @(negedge clk); v5_st = 0;
        wait (v5_done);
        for (i = 0; i < 8; i = i + 1) begin
            @(negedge clk); check64("BDT-v5-KAT0", v5_out, v5_exp0[i]); v5_ro = 1;
        end
        @(negedge clk); v5_ro = 0;
        $display("[0a] BDT-ARX-16 v0.5 KAT-0: PASS");

        // --- Test 0b: BDT-ARX v0.5 KAT-1 ---
        for (i = 0; i < 4; i = i + 1) begin @(negedge clk); v5_lk = 1; v5_in = v4_k1[i]; end
        @(negedge clk); v5_lk = 0;
        for (i = 0; i < 8; i = i + 1) begin @(negedge clk); v5_lb = 1; v5_in = i; end
        @(negedge clk); v5_lb = 0; v5_st = 1;
        @(negedge clk); v5_st = 0;
        wait (v5_done);
        for (i = 0; i < 8; i = i + 1) begin
            @(negedge clk); check64("BDT-v5-KAT1", v5_out, v5_exp1[i]); v5_ro = 1;
        end
        @(negedge clk); v5_ro = 0;
        $display("[0b] BDT-ARX-16 v0.5 KAT-1: PASS");

        // --- Test 1a: BDT-ARX v0.4 KAT-0 ---
        for (i = 0; i < 4; i = i + 1) begin @(negedge clk); v4_lk = 1; v4_in = 64'd0; end
        @(negedge clk); v4_lk = 0;
        for (i = 0; i < 8; i = i + 1) begin @(negedge clk); v4_lb = 1; v4_in = 64'd0; end
        @(negedge clk); v4_lb = 0; v4_st = 1;
        @(negedge clk); v4_st = 0;
        wait (v4_done);
        for (i = 0; i < 8; i = i + 1) begin
            @(negedge clk); check64("BDT-v4-KAT0", v4_out, v4_exp0[i]); v4_ro = 1;
        end
        @(negedge clk); v4_ro = 0;
        $display("[1a] BDT-ARX-16 v0.4 KAT-0: PASS");

        // --- Test 1b: BDT-ARX v0.4 KAT-1 ---
        for (i = 0; i < 4; i = i + 1) begin @(negedge clk); v4_lk = 1; v4_in = v4_k1[i]; end
        @(negedge clk); v4_lk = 0;
        for (i = 0; i < 8; i = i + 1) begin @(negedge clk); v4_lb = 1; v4_in = i; end
        @(negedge clk); v4_lb = 0; v4_st = 1;
        @(negedge clk); v4_st = 0;
        wait (v4_done);
        for (i = 0; i < 8; i = i + 1) begin
            @(negedge clk); check64("BDT-v4-KAT1", v4_out, v4_exp1[i]); v4_ro = 1;
        end
        @(negedge clk); v4_ro = 0;
        $display("[1b] BDT-ARX-16 v0.4 KAT-1: PASS");

        // --- Test 2: RFC 8439 ChaCha20 ---
        @(negedge clk); cc_lk = 1; cc_in = 64'h07060504_03020100;
        @(negedge clk); cc_in = 64'h0f0e0d0c_0b0a0908;
        @(negedge clk); cc_in = 64'h17161514_13121110;
        @(negedge clk); cc_in = 64'h1f1e1d1c_1b1a1918;
        @(negedge clk); cc_lk = 0; cc_lb = 1; cc_in = 64'h3320646e_61707865;
        @(negedge clk); cc_in = 64'h6b206574_79622d32;
        @(negedge clk); cc_in = 64'h09000000_00000001;
        @(negedge clk); cc_in = 64'h00000000_4a000000;
        @(negedge clk); cc_lb = 0; cc_st = 1;
        @(negedge clk); cc_st = 0;
        wait (cc_done);
        for (i = 0; i < 8; i = i + 1) begin
            @(negedge clk); check64("RFC8439-ChaCha20", cc_out, cc_exp[i]); cc_ro = 1;
        end
        @(negedge clk); cc_ro = 0;
        $display("[2]  RFC 8439 ChaCha20: PASS");

        // --- Test 3a: Ascon-128 p^12(0) ---
        for (i = 0; i < 5; i = i + 1) begin @(negedge clk); as_lb = 1; as_in = 64'd0; end
        @(negedge clk); as_lb = 0; as_st = 1;
        @(negedge clk); as_st = 0;
        wait (as_done);
        for (i = 0; i < 5; i = i + 1) begin
            @(negedge clk); check64("Ascon128-p12-0", as_out, as_exp0[i]); as_ro = 1;
        end
        @(negedge clk); as_ro = 0;
        $display("[3a] Ascon-128 p^12(0): PASS");

        // --- Test 3b: Ascon-128 p^12(0..4) ---
        for (i = 0; i < 5; i = i + 1) begin @(negedge clk); as_lb = 1; as_in = i; end
        @(negedge clk); as_lb = 0; as_st = 1;
        @(negedge clk); as_st = 0;
        wait (as_done);
        for (i = 0; i < 5; i = i + 1) begin
            @(negedge clk); check64("Ascon128-p12-01234", as_out, as_exp1[i]); as_ro = 1;
        end
        @(negedge clk); as_ro = 0;
        $display("[3b] Ascon-128 p^12(0..4): PASS");

        if (fails == 0) begin
            $display("ALL RTL KAT CHECKS PASSED (0 failures)!");
        end else begin
            $display("RTL VERIFICATION FAILED (%0d mismatches)!", fails);
            $fatal(1);
        end
        $finish;
    end
endmodule
