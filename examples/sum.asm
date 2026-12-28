; Adds the numbers in LIST and stores the total in SUM.
        .ORIG x3000
        AND R0, R0, #0      ; total
        LEA R1, LIST        ; pointer
        LD  R2, COUNT       ; numbers left
LOOP    LDR R3, R1, #0
        ADD R0, R0, R3
        ADD R1, R1, #1
        ADD R2, R2, #-1
        BRp LOOP
        ST  R0, SUM
        LEA R0, DONE
        PUTS
        HALT

COUNT   .FILL #5
LIST    .FILL #3
        .FILL #-1
        .FILL #10
        .FILL #20
        .FILL #10
SUM     .BLKW 1
DONE    .STRINGZ "Sum stored.\n"
        .END
