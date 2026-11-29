#ifndef CBRB_SIM_H
#define CBRB_SIM_H

#include <omnetpp.h>
#include <map>
#include <set>
#include <utility>

class CRBB : public omnetpp::cSimpleModule {
    enum Kind { Start, Certificate, Carry, Echo, Ready, Share, Supply, Request, Reply };

    int id, n, t, k, sender, mode, helperTarget, floodTarget;
    bool hashed, relayEnabled, echoed = false, readied = false, authorized = false;
    bool requestSent = false, dispatched = false, delivered = false, rawSeen = false;
    int localVector = 0, commitment = 0, quorum = 0, own = 0, raw = 0;
    std::set<int> readers, requested, replied, accepted;
    std::map<int, int> echoes, readies;
    std::set<std::pair<int, int>> seen;
    std::map<std::pair<int, int>, int> pending;
    long bytesSent = 0;
    size_t peakPending = 0;
    long shareBytes, vectorBytes;

    void initialize() override;
    void handleMessage(omnetpp::cMessage *message) override;
    void finish() override;
    void initiate();
    void sendPacket(Kind kind, int dst, int value = 0, int origin = -1);
    void multicast(Kind kind, int value);
    void adopt(int value);
    void retrieve();
    void progress();
    void accept(int origin, int from, int value);
    void relay(int origin, int from, int value);
};

#endif
