// network_monitor.cpp
// Build: g++ -std=c++17 -pthread network_monitor.cpp -o network_monitor
// Run: sudo ./network_monitor -i eth0 -src 192.168.1.10 -dst 192.168.1.20
// Note: change interface and IPs as needed.

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <net/if.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <signal.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

using namespace std;

// Custom Stack (simple linked stack)

template <typename T>
class Stack {
private:
    struct Node {
        T val;
        Node* next;
        Node(const T& v) : val(v), next(nullptr) {}
    };
    Node* head;
public:
    Stack() : head(nullptr) {}
    ~Stack() {
        while (head) { Node* t = head; head = head->next; delete t; }
    }
    void push(const T& v) {
        Node* n = new Node(v);
        n->next = head;
        head = n;
    }
    bool empty() const { return head == nullptr; }
    T pop() {
        if (!head) throw runtime_error("Stack::pop empty");
        Node* n = head;
        T v = n->val;
        head = head->next;
        delete n;
        return v;
    }
    T peek() const {
        if (!head) throw runtime_error("Stack::peek empty");
        return head->val;
    }
};


// Custom Queue (linked FIFO)

template <typename T>
class Queue {
private:
    struct Node {
        T val;
        Node* next;
        Node(const T& v) : val(v), next(nullptr) {}
    };
    Node* front_;
    Node* back_;
    size_t sz;
public:
    Queue() : front_(nullptr), back_(nullptr), sz(0) {}
    ~Queue() {
        while (front_) { Node* t = front_; front_ = front_->next; delete t; }
    }
    void enqueue(const T& v) {
        Node* n = new Node(v);
        if (!back_) front_ = back_ = n;
        else { back_->next = n; back_ = n; }
        ++sz;
    }
    bool dequeue(T& out) {
        if (!front_) return false;
        Node* t = front_;
        out = t->val;
        front_ = front_->next;
        if (!front_) back_ = nullptr;
        delete t;
        --sz;
        return true;
    }
    bool empty() const { return front_ == nullptr; }
    size_t size() const { return sz; }
    // peek front without popping
    bool peek(T& out) const {
        if (!front_) return false;
        out = front_->val;
        return true;
    }
};


// Packet struct

struct Packet {
    int id;
    std::chrono::system_clock::time_point ts;
    vector<uint8_t> buffer; // full raw frame
    string srcIP;
    string dstIP;
    size_t size;
    int replay_attempts;
    Packet() : id(0), size(0), replay_attempts(0) {}
};


// Global queuing and synchronization
Queue<Packet*> captureQueue;   // newly captured packets
Queue<Packet*> dissectedQueue; // filtered/replay candidate (used for replay list)
Queue<Packet*> backupQueue;    // failed replay backup

std::mutex captureMutex;
std::mutex dissectMutex;
std::atomic<int> globalPacketID{0};

std::atomic<bool> running{true};


// Utility functions

string timepoint_to_string(const chrono::system_clock::time_point& tp) {
    time_t tt = chrono::system_clock::to_time_t(tp);
    struct tm tm;
    localtime_r(&tt, &tm);
    char buf[64];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm);
    // include ms
    auto ms = chrono::duration_cast<chrono::milliseconds>(tp.time_since_epoch()).count() % 1000;
    char out[80];
    snprintf(out, sizeof(out), "%s.%03lld", buf, (long long)ms);
    return string(out);
}

string ipv4_to_string(uint32_t ip) {
    struct in_addr a;
    a.s_addr = ip;
    return string(inet_ntoa(a));
}

string vec_to_mac(const uint8_t* mac) {
    char tmp[32];
    snprintf(tmp, sizeof(tmp), "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return string(tmp);
}


// Parsing functions (Ethernet / IPv4 / IPv6 / TCP / UDP)
// Uses Stack to manage layer parsing (stack content is simply layer ids here)

enum LayerType { L_ETHERNET, L_IPV4, L_IPV6, L_TCP, L_UDP, L_UNKNOWN };

void parse_ethernet(const Packet* p, string& info, LayerType& next) {
    if (p->size < sizeof(ethhdr)) { info += "Ethernet: <too small>\n"; next = L_UNKNOWN; return; }
    const struct ethhdr* eth = (const struct ethhdr*)p->buffer.data();
    info += "Ethernet: src=" + vec_to_mac(eth->h_source) + " dst=" + vec_to_mac(eth->h_dest) + " proto=0x" + to_string(ntohs(eth->h_proto)) + "\n";
    uint16_t proto = ntohs(eth->h_proto);
    if (proto == ETH_P_IP) next = L_IPV4;
    else if (proto == ETH_P_IPV6) next = L_IPV6;
    else next = L_UNKNOWN;
}

void parse_ipv4(const Packet* p, string& info, LayerType& next) {
    // offset after ethernet
    size_t offset = sizeof(struct ethhdr);
    if (p->size < offset + sizeof(struct iphdr)) { info += "IPv4: <too small>\n"; next = L_UNKNOWN; return; }
    const struct iphdr* iph = (const struct iphdr*)(p->buffer.data() + offset);
    char saddr[INET_ADDRSTRLEN], daddr[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &(iph->saddr), saddr, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &(iph->daddr), daddr, INET_ADDRSTRLEN);
    info += string("IPv4: src=") + saddr + " dst=" + daddr + " proto=" + to_string((int)iph->protocol) + "\n";
    // next layer
    if (iph->protocol == IPPROTO_TCP) next = L_TCP;
    else if (iph->protocol == IPPROTO_UDP) next = L_UDP;
    else next = L_UNKNOWN;
}

void parse_ipv6(const Packet* p, string& info, LayerType& next) {
    size_t offset = sizeof(struct ethhdr);
    if (p->size < offset + sizeof(struct ip6_hdr)) { info += "IPv6: <too small>\n"; next = L_UNKNOWN; return; }
    const struct ip6_hdr* ip6 = (const struct ip6_hdr*)(p->buffer.data() + offset);
    char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &(ip6->ip6_src), src, INET6_ADDRSTRLEN);
    inet_ntop(AF_INET6, &(ip6->ip6_dst), dst, INET6_ADDRSTRLEN);
    uint8_t nxt = ip6->ip6_ctlun.ip6_un1.ip6_un1_nxt;
    info += string("IPv6: src=") + src + " dst=" + dst + " next=" + to_string((int)nxt) + "\n";
    if (nxt == IPPROTO_TCP) next = L_TCP;
    else if (nxt == IPPROTO_UDP) next = L_UDP;
    else next = L_UNKNOWN;
}

void parse_tcp(const Packet* p, string& info) {
    size_t ethoff = sizeof(struct ethhdr);
    if (p->size < ethoff + sizeof(struct iphdr) + sizeof(struct tcphdr)) {
        // attempt IPv6 offset
        if (p->size < ethoff + sizeof(struct ip6_hdr) + sizeof(struct tcphdr)) { info += "TCP: <too small>\n"; return; }
    }
    // Need to find transport offset: if IPv4 header present, calculate its header length
    uint8_t proto_v4 = 0;
    const struct iphdr* iph = nullptr;
    if (p->size >= ethoff + sizeof(struct iphdr)) {
        iph = (const struct iphdr*)(p->buffer.data() + ethoff);
        if (iph->version == 4) proto_v4 = 1;
    }
    size_t iph_len = 0;
    size_t tcp_off = 0;
    if (proto_v4) {
        iph_len = iph->ihl * 4;
        tcp_off = ethoff + iph_len;
    } else {
        tcp_off = ethoff + sizeof(struct ip6_hdr);
    }
    if (p->size < tcp_off + sizeof(struct tcphdr)) { info += "TCP: <too small>\n"; return; }
    const struct tcphdr* tcph = (const struct tcphdr*)(p->buffer.data() + tcp_off);
    info += string("TCP: sport=") + to_string(ntohs(tcph->source)) + " dport=" + to_string(ntohs(tcph->dest)) + " seq=" + to_string(ntohl(tcph->seq)) + "\n";
}

void parse_udp(const Packet* p, string& info) {
    size_t ethoff = sizeof(struct ethhdr);
    uint8_t proto_v4 = 0;
    const struct iphdr* iph = nullptr;
    if (p->size >= ethoff + sizeof(struct iphdr)) {
        iph = (const struct iphdr*)(p->buffer.data() + ethoff);
        if (iph->version == 4) proto_v4 = 1;
    }
    size_t iph_len = 0;
    size_t udp_off = 0;
    if (proto_v4) {
        iph_len = iph->ihl * 4;
        udp_off = ethoff + iph_len;
    } else {
        udp_off = ethoff + sizeof(struct ip6_hdr);
    }
    if (p->size < udp_off + sizeof(struct udphdr)) { info += "UDP: <too small>\n"; return; }
    const struct udphdr* udph = (const struct udphdr*)(p->buffer.data() + udp_off);
    info += string("UDP: sport=") + to_string(ntohs(udph->source)) + " dport=" + to_string(ntohs(udph->dest)) + " len=" + to_string(ntohs(udph->len)) + "\n";
}


// Extract source and dest IPs (simple attempt handling IPv4 & IPv6)

void extract_ips(Packet* p) {
    p->srcIP = "";
    p->dstIP = "";
    if (p->size < sizeof(struct ethhdr)) return;
    const struct ethhdr* eth = (const struct ethhdr*)p->buffer.data();
    uint16_t proto = ntohs(eth->h_proto);
    if (proto == ETH_P_IP) {
        size_t off = sizeof(struct ethhdr);
        if (p->size >= off + sizeof(struct iphdr)) {
            const struct iphdr* iph = (const struct iphdr*)(p->buffer.data() + off);
            char s[INET_ADDRSTRLEN], d[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &(iph->saddr), s, INET_ADDRSTRLEN);
            inet_ntop(AF_INET, &(iph->daddr), d, INET_ADDRSTRLEN);
            p->srcIP = s; p->dstIP = d;
        }
    } else if (proto == ETH_P_IPV6) {
        size_t off = sizeof(struct ethhdr);
        if (p->size >= off + sizeof(struct ip6_hdr)) {
            const struct ip6_hdr* ip6 = (const struct ip6_hdr*)(p->buffer.data() + off);
            char s[INET6_ADDRSTRLEN], d[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, &(ip6->ip6_src), s, INET6_ADDRSTRLEN);
            inet_ntop(AF_INET6, &(ip6->ip6_dst), d, INET6_ADDRSTRLEN);
            p->srcIP = s; p->dstIP = d;
        }
    }
}


// Display functions

void display_packet_summary(Packet* p) {
    cout << "[" << p->id << "] " << timepoint_to_string(p->ts)
         << " size=" << p->size << " src=" << (p->srcIP.size()?p->srcIP:"-")
         << " dst=" << (p->dstIP.size()?p->dstIP:"-") << "\n";
}

void display_dissect(Packet* p) {
    cout << "=== Dissection for packet " << p->id << " ===\n";
    string info;
    Stack<LayerType> stk;
    stk.push(L_ETHERNET);
    while (!stk.empty()) {
        LayerType layer = stk.pop();
        LayerType next = L_UNKNOWN;
        if (layer == L_ETHERNET) parse_ethernet(p, info, next);
        else if (layer == L_IPV4) parse_ipv4(p, info, next);
        else if (layer == L_IPV6) parse_ipv6(p, info, next);
        else if (layer == L_TCP) parse_tcp(p, info);
        else if (layer == L_UDP) parse_udp(p, info);
        if (next != L_UNKNOWN) stk.push(next);
    }
    cout << info << "=== End ===\n";
}

// Capture thread: opens raw socket and pushes captured packets to captureQueue

void capture_thread_func(const string& ifname) {
    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) {
        perror("socket");
        running = false;
        return;
    }

    // bind to interface
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = if_nametoindex(ifname.c_str());
    if (sll.sll_ifindex == 0) {
        cerr << "Interface " << ifname << " not found\n";
        close(sock);
        running = false;
        return;
    }
    if (bind(sock, (struct sockaddr*)&sll, sizeof(sll)) < 0) {
        perror("bind");
        close(sock);
        running = false;
        return;
    }

    cout << "Capture socket opened on " << ifname << ", ifindex=" << sll.sll_ifindex << "\n";

    const size_t BUFSZ = 65536;
    vector<uint8_t> buf(BUFSZ);

    while (running) {
        ssize_t len = recvfrom(sock, buf.data(), BUFSZ, 0, NULL, NULL);
        if (len < 0) {
            if (errno == EINTR) continue;
            perror("recvfrom");
            break;
        }
        // create Packet object
        Packet* p = new Packet();
        p->id = ++globalPacketID;
        p->ts = chrono::system_clock::now();
        p->size = (size_t)len;
        p->replay_attempts = 0;
        p->buffer.assign(buf.begin(), buf.begin() + len);
        extract_ips(p);

        {
            // enqueue to captureQueue (thread-safe minimal)
            std::lock_guard<std::mutex> lg(captureMutex);
            captureQueue.enqueue(p);
        }
    }
    close(sock);
}


// Dissector thread: continuously takes from captureQueue, dissects, and optionally
// filters into the replay queue based on user-provided IP filters.

struct FilterCriteria {
    string src; // empty means don't check
    string dst;
    size_t oversize_threshold_count = 10; // after this many large packets, skip >1500
    size_t oversize_count = 0;
    size_t oversize_size_limit = 1500;
};

void dissector_thread_func(FilterCriteria criteria) {
    while (running) {
        Packet* p = nullptr;
        {
            std::lock_guard<std::mutex> lg(captureMutex);
            if (!captureQueue.empty()) captureQueue.dequeue((Packet*&)p);
        }
        if (!p) {
            // no packet right now
            this_thread::sleep_for(chrono::milliseconds(50));
            continue;
        }

        // simple dissection: find layers and print summary
        display_packet_summary(p);

        // Apply oversize skipping logic
        if (p->size > criteria.oversize_size_limit) {
            criteria.oversize_count++;
            if (criteria.oversize_count > criteria.oversize_threshold_count) {
                cout << "Skipping oversized packet " << p->id << " (size=" << p->size << ")\n";
                delete p;
                continue;
            }
        }

        // Filter by src/dst IPs if specified
        bool matches = true;
        if (!criteria.src.empty()) {
            if (p->srcIP != criteria.src) matches = false;
        }
        if (!criteria.dst.empty()) {
            if (p->dstIP != criteria.dst) matches = false;
        }

        if (matches) {
            // push into dissected/replay queue
            std::lock_guard<std::mutex> lg(dissectMutex);
            dissectedQueue.enqueue(p);
            cout << "Packet " << p->id << " moved to replay list (delay=" << (p->size / 1000.0) << " ms)\n";
        } else {
            // not filtered: safe to free
            delete p;
        }
    }
}


// Replay thread: takes from dissectedQueue and replays via raw socket.

void replay_thread_func(const string& ifname) {
    int send_sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (send_sock < 0) {
        perror("replay socket");
        running = false;
        return;
    }
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = if_nametoindex(ifname.c_str());
    if (sll.sll_ifindex == 0) {
        cerr << "Interface " << ifname << " not found for replay\n";
        close(send_sock);
        running = false;
        return;
    }

    cout << "Replay socket bound to ifindex=" << sll.sll_ifindex << "\n";

    while (running) {
        Packet* p = nullptr;
        {
            std::lock_guard<std::mutex> lg(dissectMutex);
            if (!dissectedQueue.empty()) dissectedQueue.dequeue((Packet*&)p);
        }
        if (!p) {
            this_thread::sleep_for(chrono::milliseconds(50));
            continue;
        }

        // Estimate delay
        double delay_ms = (double)p->size / 1000.0;
        // Sleep to simulate delay
        if (delay_ms > 0) this_thread::sleep_for(chrono::milliseconds((int)delay_ms));

        bool success = false;
        for (int attempt = 0; attempt < 3; ++attempt) { // attempt 0..2 => up to 3 tries but spec said capped at 2 retries => attempt 0 + 2 retries = 3 tries
            ssize_t sent = sendto(send_sock, p->buffer.data(), p->buffer.size(), 0,
                                  (struct sockaddr*)&sll, sizeof(sll));
            if (sent == (ssize_t)p->buffer.size()) {
                success = true;
                cout << "Replayed packet " << p->id << " successfully on attempt " << (attempt+1) << "\n";
                break;
            } else {
                cerr << "Replay attempt " << (attempt+1) << " failed for packet " << p->id
                     << " (sent=" << sent << " errno=" << errno << ")\n";
                p->replay_attempts++;
                if (attempt >= 2) break; // reached 2 retries
                this_thread::sleep_for(chrono::milliseconds(100)); // small backoff
            }
        }

        if (!success) {
            cout << "Moving packet " << p->id << " to backup after failed replays\n";
            backupQueue.enqueue(p);
        } else {
            delete p;
        }
    }

    close(send_sock);
}


// Simple function to display current lists (IDs, timestamps, IPs)


void display_lists() {
    cout << "=== Current Queues Status ===\n";
    // captureQueue  we cannot iterate easily because of our simple queue; we'll display counts
    // But queue doesn't expose count for captureQueue; we can approximate by size accessor or skip.
    cout << "Note: summaries printed during processing; captured packets are printed on arrival.\n";
    cout << "Backup queue contents (IDs):\n";
    // We don't have an iterator on backupQueue. For demonstration, pop and re-enqueue.
    vector<Packet*> temp;
    Packet* p = nullptr;
    while (backupQueue.dequeue((Packet*&)p)) {
        cout << p->id << " (src=" << p->srcIP << " dst=" << p->dstIP << ")\n";
        temp.push_back(p);
    }
    for (auto q : temp) backupQueue.enqueue(q);
    cout << "=== End ===\n";
}


// Command-line parsing simple

void print_usage(const char* prog) {
    cout << "Usage: sudo " << prog << " -i <interface> [-src x.x.x.x] [-dst x.x.x.x]\n";
}


// Main: starts capture + dissector + replay, runs for 60 seconds demo

int main(int argc, char* argv[]) {
    ios::sync_with_stdio(false);
    string ifname = "eth0";
    FilterCriteria filter;
    // parse args
    for (int i=1; i<argc; ++i) {
        string a = argv[i];
        if (a == "-i" && i+1 < argc) { ifname = argv[++i]; }
        else if (a == "-src" && i+1 < argc) { filter.src = argv[++i]; }
        else if (a == "-dst" && i+1 < argc) { filter.dst = argv[++i]; }
        else if (a == "-h" || a == "--help") { print_usage(argv[0]); return 0; }
    }

    cout << "Starting Network Monitor on interface " << ifname << "\n";
    if (!filter.src.empty()) cout << "Filtering source IP = " << filter.src << "\n";
    if (!filter.dst.empty()) cout << "Filtering dest   IP = " << filter.dst << "\n";

    // start threads
    thread cap_thread(capture_thread_func, ifname);
    thread dis_thread(dissector_thread_func, filter);
    thread rep_thread(replay_thread_func, ifname);

    // run for 60 seconds demo (capture + dissect + replay)
    cout << "Demo: capturing for 60 seconds...\n";
    for (int i=0; i<60; ++i) {
        this_thread::sleep_for(chrono::seconds(1));
        if (!running) break;
    }

    // stop
    cout << "Demo time reached. Shutting down...\n";
    running = false;

    // join threads
    if (cap_thread.joinable()) cap_thread.join();
    if (dis_thread.joinable()) dis_thread.join();
    if (rep_thread.joinable()) rep_thread.join();

    // show lists/backup
    display_lists();

    // cleanup leftover packets in queues
    Packet* p = nullptr;
    while (captureQueue.dequeue((Packet*&)p)) { delete p; }
    while (dissectedQueue.dequeue((Packet*&)p)) { delete p; }
    while (backupQueue.dequeue((Packet*&)p)) { delete p; }

    cout << "Network Monitor terminated.\n";
    return 0;
}
