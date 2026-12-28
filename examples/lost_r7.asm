; A classic bug to practise on: GREET calls PUTS, which overwrites R7,
; so its RET goes back to itself. Run it and type: continue
        .ORIG x3000
        JSR GREET
        HALT

GREET   LEA R0, HELLO
        PUTS
        RET

HELLO   .STRINGZ "Hello!\n"
        .END
