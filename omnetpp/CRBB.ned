simple CRBB
{
    parameters:
        int id;
        int n;
        int t;
        int c;
        int senderId;
        int messageLen;
        int byzantineMode = default(0);
        int variant = default(0);
        int equivocateFirst = default(4);
        int helperTarget = default(-1);
        int floodTarget = default(-1);
        int floodCount = default(3000);
        string readers = default("3 4");
        bool relayEnabled = default(true);
        double authorizationDelay @unit(s) = default(0s);

    gates:
        input in[];
        output out[];
}
