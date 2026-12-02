#include <iostream>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/errno.h>
#include <linux/ptrace.h>
#include <sys/user.h>
#include <cstdio>
#include <string>
#include <queue>
#include <unordered_set>
#include <unordered_map>
#include <vector>

// base class for page replacement policies
class Policy {
    public:
        Policy(int n) : maxFrames(n) {}
        virtual ~Policy() {}
        // reference one page, returns true if it caused a page fault
        virtual bool access(unsigned long long page) = 0;
    protected:
        int maxFrames;  // number of frames allocated to the process
};

// FIFO page replacement policy
class FIFOPolicy : public Policy {
    public:
        FIFOPolicy(int n) : Policy(n) {}

        bool access(unsigned long long page) override {
            if (resident.count(page))   // hit
                return false;
            if ((int)resident.size() == maxFrames) {    // memory full
                unsigned long long victim = order.front();
                order.pop();
                resident.erase(victim);
            }
            order.push(page);   // load the new page
            resident.insert(page);
            return true;    // page fault
        }
    private:
        std::queue<unsigned long long> order; 
        std::unordered_set<unsigned long long> resident; 
};

// LRU page replacement policy
class LRUPolicy : public Policy {
public:
    LRUPolicy(int n) : Policy(n), time(0) {}

    bool access(unsigned long long page) override {
        time++;
        if (lastUsed.count(page)) {    // hit
            lastUsed[page] = time;
            return false;
        }
        if ((int)lastUsed.size() == maxFrames) {    // memory full
            unsigned long long victim = 0;
            unsigned long long oldest = ~0ULL;
            for (auto &entry : lastUsed) {
                if (entry.second < oldest) {
                    oldest = entry.second;
                    victim = entry.first;
                }
            }
            lastUsed.erase(victim);
        }
        lastUsed[page] = time;  // load the new page
        return true;    // page fault
    }
private:
    unsigned long long time;
    std::unordered_map<unsigned long long, unsigned long long> lastUsed;
};

// Clock page replacement policy
class ClockPolicy : public Policy {
public:
    ClockPolicy(int n) : Policy(n), hand(0) {}

    bool access(unsigned long long page) override {
        if (slotOf.count(page)) {   // hit
            refBit[slotOf[page]] = true;
            return false;
        }
        if ((int)frames.size() < maxFrames) {   // an empty frame is available
            slotOf[page] = frames.size();
            frames.push_back(page);
            refBit.push_back(true);
            return true;
        }
        while (refBit[hand]) {  // give second chances
            refBit[hand] = false;
            hand = (hand + 1) % maxFrames;
        }
        slotOf.erase(frames[hand]);    // evict the victim under the hand
        frames[hand] = page;    // new page takes its slot
        refBit[hand] = true;
        slotOf[page] = hand;
        hand = (hand + 1) % maxFrames;  // move past the new page
        return true;    // page fault
    }
private:
    std::vector<unsigned long long> frames;
    std::vector<bool> refBit;
    std::unordered_map<unsigned long long, int> slotOf;
    int hand;
};

// LFU page replacement policy
class LFUPolicy : public Policy {
public:
    LFUPolicy(int n) : Policy(n), time(0) {}

    bool access(unsigned long long page) override {
        time++;
        if (useCount.count(page)) {    // hit
            useCount[page]++;
            return false;
        }
        if ((int)useCount.size() == maxFrames) {    // memory full
            unsigned long long victim = 0;
            unsigned long long fewest = ~0ULL;
            unsigned long long earliest = ~0ULL;
            for (auto &entry : useCount) {
                unsigned long long p = entry.first;
                unsigned long long uses = entry.second;
                // smaller count wins, on a tie, the page loaded earliest wins
                if (uses < fewest || (uses == fewest && loadedAt[p] < earliest)) {
                    fewest = uses;
                    earliest = loadedAt[p];
                    victim = p;
                }
            }
            useCount.erase(victim);
            loadedAt.erase(victim);
        }
        useCount[page] = 1;     // load the new page
        loadedAt[page] = time;
        return true;    // page fault
    }
private:
    unsigned long long time;
    std::unordered_map<unsigned long long, unsigned long long> useCount;
    std::unordered_map<unsigned long long, unsigned long long> loadedAt;
};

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

        int frames = 10;
        Policy *policy = new LFUPolicy(frames);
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
            if (policy->access(page)) {
                pgfault++;
            }
            // show references that move to a different page
            if (page != prevPage) {
                printf("[%llu/%llu] at %llx Page %llx\n", mref, pgfault, addr, page);
                prevPage = page;
            }

            // resumes the child for exacgtly one more instruction
            ptrace((__ptrace_request) PTRACE_SINGLESTEP, ch_pid, nullptr, nullptr);
        }
        printf("Page Allocation: %d, RefCount: %llu, Page Faults: %llu (%.4f%%)\n", frames, mref, pgfault, 100.0 * pgfault / mref);
        delete policy;
    }
    return 0;
}
