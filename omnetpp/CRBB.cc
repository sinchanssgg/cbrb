#include "CRBB.h"
#include <algorithm>
#include <memory>
#include <sstream>

using namespace omnetpp;
Define_Module(CRBB);

// Commitment values and share validity are symbolic. Only packet sizes and
// event scheduling are simulated; Rust executes the cryptographic operations.
void CRBB::initialize() {
    id = par("id");
    n = par("n");
    t = par("t");
    int c = par("c");
    sender = par("senderId");
    mode = par("byzantineMode");
    helperTarget = par("helperTarget");
    floodTarget = par("floodTarget");
    hashed = par("variant").intValue() == 1;
    relayEnabled = par("relayEnabled");
    int messageLen = par("messageLen");
    if (t < 0 || c < 0 || n < std::max(3L*t + 1, 2L*t + c + 2)
        || sender < 0 || sender >= n || messageLen < 0)
        throw cRuntimeError("invalid CBRB parameters");
    k = t + c + 1;
    long coordinates = (messageLen + 30L) / 31L;
    shareBytes = 64 * coordinates;
    vectorBytes = 32 * k * coordinates;
    std::istringstream input(par("readers").stdstringValue());
    int reader;
    while (input >> reader) {
        if (reader < 0 || reader >= n || reader == sender || !readers.insert(reader).second)
            throw cRuntimeError("invalid CBRB reader set");
    }
    if (!input.eof() || readers.empty())
        throw cRuntimeError("readers must be a space-separated list of shareholder IDs");
    if (id == sender) scheduleAt(SIMTIME_ZERO, new cMessage("start", Start));
}

void CRBB::initiate() {
    int remaining = k;
    int split = par("equivocateFirst");
    for (int dst = 0; dst < n; ++dst) {
        int value = mode == 3 && dst >= split ? 2 : 1;
        if (dst != sender && (mode != 4 || remaining-- > 0))
            sendPacket(Share, dst, value, dst);
        sendPacket(Carry, dst, value);
    }
}

void CRBB::handleMessage(cMessage *rawMessage) {
    std::unique_ptr<cMessage> message(rawMessage);
    if (message->getKind() == Start) {
        initiate();
        return;
    }
    const auto kind = static_cast<Kind>(message->getKind());
    const int from = message->par("from");
    const int value = message->par("value");
    const int origin = message->par("origin");
    switch (kind) {
    case Carry:
        if (from == sender && !echoed) {
            localVector = value;
            echoed = true;
            multicast(Echo, value);
        }
        break;
    case Echo:
        if (!commitment && echoes.emplace(from, value).second && !readied) {
            const auto count = std::count_if(echoes.begin(), echoes.end(),
                [value](const auto &entry) { return entry.second == value; });
            if (count >= n - t) {
                readied = true;
                multicast(Ready, value);
            }
        }
        break;
    case Ready:
        if (!commitment && readies.emplace(from, value).second) {
            const auto count = std::count_if(readies.begin(), readies.end(),
                [value](const auto &entry) { return entry.second == value; });
            if (!readied && count >= t + 1) {
                readied = true;
                multicast(Ready, value);
            }
            if (!hashed && count >= 2*t + 1) adopt(value);
            if (hashed && count >= n - t) quorum = value;
        }
        break;
    case Request:
        if (hashed && (localVector == value || commitment == value) && replied.insert(from).second)
            sendPacket(Reply, from, value);
        break;
    case Reply:
        if (hashed && !commitment && requested.erase(from) && value == quorum)
            adopt(value);
        break;
    case Share:
        if (!rawSeen && from == sender && id != sender && origin == id) {
            rawSeen = true;
            raw = value;
        }
        break;
    case Certificate:
        if (from == sender && id != sender && !authorized) {
            authorized = true;
            if (!readers.count(id)) {
                pending.clear();
                seen.clear();
            }
            if (mode == 6 && readers.count(floodTarget)) {
                for (int i = 0; i < par("floodCount").intValue(); ++i)
                    sendPacket(Supply, floodTarget, 0, i % n);
            }
        }
        break;
    case Supply:
        if (id != sender && origin >= 0 && origin < n && origin != sender
            && !delivered && (!authorized || readers.count(id))
            && seen.emplace(origin, from).second) {
            pending.emplace(std::make_pair(origin, from), value);
            peakPending = std::max(peakPending, pending.size());
        }
        break;
    default:
        throw cRuntimeError("unexpected CBRB event");
    }
    retrieve();
    progress();
}

void CRBB::adopt(int value) {
    commitment = value;
    echoes.clear();
    readies.clear();
    requested.clear();
    recordScalar("vk_adopted_ms", simTime().dbl() * 1000);
    if (id == sender) {
        for (int dst = 0; dst < n; ++dst)
            if (dst != sender) sendPacket(Certificate, dst);
    }
}

void CRBB::retrieve() {
    if (!hashed || !quorum || commitment) return;
    if (localVector == quorum) {
        adopt(localVector);
        return;
    }
    if (requestSent) return;
    std::set<int> targets;
    for (const auto &entry : echoes) {
        if (entry.second == quorum) targets.insert(entry.first);
        if (targets.size() == static_cast<size_t>(t + 1)) {
            requestSent = true;
            requested = targets;
            for (int target : targets) sendPacket(Request, target, quorum);
            return;
        }
    }
}

void CRBB::progress() {
    if (!commitment) return;
    if (raw) {
        if (raw == commitment) own = raw;
        raw = 0;
    }
    if (!authorized) return;
    if (own && !dispatched) {
        dispatched = true;
        if (mode == 1) {
            if (readers.count(helperTarget)) sendPacket(Supply, helperTarget, own, id);
        } else {
            if (mode == 2 || mode == 5) relay(id, id, 0);
            if (readers.count(id) && !delivered) accept(id, id, own);
            else relay(id, id, own);
        }
    }
    while (!delivered && !pending.empty()) {
        auto entry = pending.begin();
        auto key = entry->first;
        int value = entry->second;
        pending.erase(entry);
        accept(key.first, key.second, value);
    }
}

void CRBB::accept(int origin, int from, int value) {
    if ((from != origin && !readers.count(from)) || value != commitment
        || !accepted.insert(origin).second) return;
    if (origin == id) {
        own = value;
        dispatched = true;
    }
    if (relayEnabled || origin == id) relay(origin, from, value);
    if (accepted.size() == static_cast<size_t>(k)) {
        delivered = true;
        accepted.clear();
        pending.clear();
        seen.clear();
        recordScalar("recon_done_ms", simTime().dbl() * 1000);
    }
}

void CRBB::relay(int origin, int from, int value) {
    for (int reader : readers)
        if (reader != id && reader != from) sendPacket(Supply, reader, value, origin);
}

void CRBB::sendPacket(Kind kind, int dst, int value, int origin) {
    auto *message = new cMessage("cbrb", kind);
    message->addPar("from") = id;
    message->addPar("value") = value;
    message->addPar("origin") = origin;
    simtime_t delay = kind == Certificate ? par("authorizationDelay").doubleValue() : 0;
    if (dst == id) {
        scheduleAt(simTime() + delay, message);
        return;
    }
    // Fixed bincode envelope overhead, including the enum tag for votes.
    switch (kind) {
    case Carry: case Reply: bytesSent += 28 + 8L*k + vectorBytes; break;
    case Echo: case Ready: bytesSent += 24 + (hashed ? 32 : 8 + 8L*k + vectorBytes); break;
    case Share: case Supply: bytesSent += 40 + shareBytes; break;
    case Request: bytesSent += 52; break;
    default: break;
    }
    sendDelayed(message, delay, "out", dst);
}

void CRBB::multicast(Kind kind, int value) {
    for (int dst = 0; dst < n; ++dst) sendPacket(kind, dst, value);
}

void CRBB::finish() {
    recordScalar("bytes_sent", bytesSent);
    recordScalar("pending_peak", peakPending);
    recordScalar("delivered", delivered);
    recordScalar("commitment_adopted", commitment != 0);
}
