network Network
{
    parameters:
        int n = default(7);
        int t = default(2);
        int c = default(1);
        int senderId = default(0);
        int messageLen = default(32);
        double linkDelay @unit(s) = default(1ms);

    submodules:
        node[n]: CRBB {
            parameters:
                id = index;
                n = parent.n;
                t = parent.t;
                c = parent.c;
                senderId = parent.senderId;
                messageLen = parent.messageLen;
            gates:
                in[n];
                out[n];
        }

    connections allowunconnected:
        for i=0..n-1, for j=0..n-1, if i != j {
            node[i].out[j] --> { delay = parent.linkDelay; } --> node[j].in[i];
        }
}
