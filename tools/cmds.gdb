set pagination off
set confirm off
set breakpoint pending on
handle SIGSEGV nostop noprint pass
handle SIGUSR1 nostop noprint pass
handle SIGUSR2 nostop noprint pass
handle SIGALRM nostop noprint pass
handle SIGCHLD nostop noprint pass
handle SIG34 nostop noprint pass
handle SIG35 nostop noprint pass
starti
hbreak *0x4d8e36
continue
echo \n=== HIT OEP ===\n
info registers eip esp
dump binary memory /tmp/init.bin 0x400000 0x5a6000
echo dumped\n
kill
quit
