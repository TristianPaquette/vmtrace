#include <iostream>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/errno.h>
#include <linux/ptrace.h>
#include <sys/user.h>
#include <cstdio>

int main(int argc, char* argv[]) {
    pid_t ch_pid = fork();
    if (ch_pid == 0) {
        // Tell parent to trace this process
        ptrace(static_cast<__ptrace_request>(PTRACE_TRACEME), getpid(), nullptr, nullptr);
        raise(SIGSTOP); // stop myself so the parent can start tracing
        char *args[] = {(char *) "./short-loop", nullptr};
        execvp(args[0], args);
    } else {
        // holds a copy of the childs registers each time it stops
        user_regs_struct regs;
        // Wait for the child to stop before starting to trace its system calls
        wait(nullptr);
        perror("After first wait in parent");
        ptrace((__ptrace_request) PTRACE_SETOPTIONS, ch_pid, nullptr, PTRACE_O_TRACESYSGOOD);
        perror("After PTRACE_SETOPTIONS");
        // modification #1: SINGLESTEP instead of SYSCALL, so the child stops after every instruction
        ptrace((__ptrace_request) PTRACE_SINGLESTEP, ch_pid, nullptr, nullptr);
        perror("After PTRACE_SINGLESTEP");

        unsigned long long pageSize = sysconf(_SC_PAGESIZE);
        unsigned long long mref = 0;         // memory references traced so far
        unsigned long long pgfault = 0;      // page faults so far
        unsigned long long prevPage = ~0ull; // page of the previous reference

        while(true) {
            pid_t who = wait(nullptr);
            if (errno)
                perror("After parent wait in loop");
            if (who == -1 || errno) break;
            // copy the childs registers into regs
            ptrace((__ptrace_request) PTRACE_GETREGS, ch_pid, nullptr, &regs);
            // modification #2: derive the virtual page number from the address
            unsigned long long addr = regs.rip;
            unsigned long long page = addr / pageSize;
            mref++;
            
            // show references that move to a different page
            if (page != prevPage) {
                printf("[%llu/%llu] at %llx Page %llx\n", mref, pgfault, addr, page);
                prevPage = page;
            }

            // resumes the child for exacgtly one more instruction
            ptrace((__ptrace_request) PTRACE_SINGLESTEP, ch_pid, nullptr, nullptr);
        }
        printf("RefCount: %llu, Page Faults: %llu\n", mref, pgfault);
    }
    return 0;
}
