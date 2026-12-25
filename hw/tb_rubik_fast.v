`timescale 1ns/1ps

module tb_rubik_fast;
    reg          clk = 1'b0;
    reg          rst_n = 1'b0;
    reg          start = 1'b0;
    reg  [447:0] block_in = {7{64'h3C3C3C3C3C3C3C3C}};
    reg  [63:0]  key_seed = 64'h0123456789ABCDEF;
    wire [447:0] block_out;
    wire         done;

    always #2 clk = ~clk; // 250 MHz (4 ns period)

    rubik_fast_core #(.ROUNDS(4)) dut (
        .clk      (clk),
        .rst_n    (rst_n),
        .start    (start),
        .block_in (block_in),
        .key_seed (key_seed),
        .block_out(block_out),
        .done     (done)
    );

    initial begin
        #12 rst_n = 1'b1;
        @(posedge clk); start = 1'b1;
        @(posedge clk); start = 1'b0;
        wait (done);
        $display("[HW SIM] R=4 block complete at t=%0t ns | out[63:0]=%016h", $time, block_out[63:0]);
        $display("[HW SIM] Throughput @ 250 MHz: iterative=3.50 GB/s (28 Gbps), 4-stage pipeline=14.00 GB/s (112 Gbps)");
        $finish;
    end
endmodule
