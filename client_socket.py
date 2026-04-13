from btcp.btcp_socket import BTCPSocket, BTCPStates, raise_NotImplementedError
from btcp.lossy_layer import LossyLayer
from btcp.constants import *

import queue
import logging
import random
import time
import threading


logger = logging.getLogger(__name__)


class BTCPClientSocket(BTCPSocket):
    """bTCP client socket
    A client application makes use of the services provided by bTCP by calling
    connect, send, shutdown, and close.

    You're implementing the transport layer, exposing it to the application
    layer as a (variation on) socket API.

    To implement the transport layer, you also need to interface with the
    network (lossy) layer. This happens by both calling into it
    (LossyLayer.send_segment) and providing callbacks for it
    (BTCPClientSocket.lossy_layer_segment_received, lossy_layer_tick).

    Your implementation will operate in two threads, the network thread,
    where the lossy layer "lives" and where your callbacks will be called from,
    and the application thread, where the application calls connect, send, etc.
    This means you will need some thread-safe information passing between
    network thread and application thread.
    Writing a boolean or enum attribute in one thread and reading it in a loop
    in another thread should be sufficient to signal state changes.
    Lists, however, are not thread safe, so to pass data and segments around
    you probably want to use queues*, or a similar thread safe collection.

    * See <https://docs.python.org/3/library/queue.html>
    """


    def __init__(self, window, timeout, isn=None):
        """Constructor for the bTCP client socket. Allocates local resources
        and starts an instance of the Lossy Layer.
        """
        logger.debug("__init__ called")
        super().__init__(window, timeout, isn)
        self._lossy_layer = LossyLayer(self, CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT)

        # The data buffer used by send() to send data from the application
        # thread into the network thread. Bounded in size.
        self._sendbuf = queue.Queue(maxsize=1000)
        self._state = BTCPStates.CLOSED
        self._handshake_finished = False
        self._seqnum = random.randint(0, 0xFFFF)
        self._acknum = 0
        self._unacked = []           # list of seqnum, segment_bytes, timestamp_ns
        self._unacked_lock = threading.Lock()
        self._shutdown_finished = False
        self._lossy_layer.start_network_thread()

        logger.info("Socket initialized with sendbuf size 1000")


    ###########################################################################
    ### The following section is the interface between the transport layer  ###
    ### and the lossy (network) layer. When a segment arrives, the lossy    ###
    ### layer will call the lossy_layer_segment_received method "from the   ###
    ### network thread". In that method you should handle the checking of   ###
    ### the segment, and take other actions that should be taken upon its   ###
    ### arrival.                                                            ###
    ###                                                                     ###
    ### Of course you can implement this using any helper methods you want  ###
    ### to add.                                                             ###
    ###########################################################################

    def lossy_layer_segment_received(self, segment):
        """Called by the lossy layer whenever a segment arrives.

        Things you should expect to handle here (or in helper methods called
        from here):
            - checksum verification (and deciding what to do if it fails)
            - receiving syn/ack during handshake
            - receiving ack and registering the corresponding segment as being
              acknowledged
            - receiving fin/ack during termination
            - any other handling of the header received from the server

        Remember, we expect you to implement this *as a state machine!*
        You have quite a bit of freedom in how you do this, but we at least
        expect you to *keep track of the state the protocol is in*,
        *perform the appropriate state transitions based on events*, and
        *alter behaviour based on that state*.

        So when you receive the segment, do the processing that is common
        for all states (verifying the checksum, parsing it into header values
        and data...).
        Then check the protocol state, do appropriate state-based processing
        (e.g. a FIN is not an acceptable segment in ACCEPTING state, whereas a
        SYN is).
        Finally, do post-processing that is common to all states.

        You could e.g. implement the state-specific processing in a helper
        function per state, and simply call the appropriate helper function
        based on which state you are in.
        In that case, it will be very helpful to split your processing into
        smaller helper functions, that you can combine as needed into a larger
        function for each state.
        """

        seqnum, acknum, syn_flag, ack_flag, fin_flag, window, length, checksum = self.unpack_segment_header(segment[:10])
        if not self.verify_checksum(segment):
            logger.info("checksum failed") # placeholder, probably discarding the segment is the best as the pdf says
            return

        if self._state == BTCPStates.SYN_SENT:
                if syn_flag and ack_flag and acknum == self._seqnum + 1:
                    logger.info(f"SYN-ACK received: seq={seqnum} ack={acknum}")
                    
                    self._acknum = seqnum + 1
                    self._seqnum += 1
                    self._seqnum = self._seqnum % 65536
                    ack_segment = self.build_segment_header(self._seqnum, self._acknum, ack_set=True)
                    if len(ack_segment) < SEGMENT_SIZE:
                        ack_segment += b'\x00' * (SEGMENT_SIZE - len(ack_segment))
                    checksum = self.in_cksum(ack_segment)
                    ack_segment = ack_segment[:8] + checksum.to_bytes(2, 'big') + ack_segment[10:]
                    self._lossy_layer.send_segment(ack_segment)
                    
                    self._state = BTCPStates.ESTABLISHED
                    self._handshake_finished = True
                    logger.info("handshake successful")

        elif self._state == BTCPStates.ESTABLISHED:
            if ack_flag:
                with self._unacked_lock:
                    self._unacked = [
                        (seq, seg, ts) for seq, seg, ts in self._unacked
                        if ((seq - acknum) % 65536) < 32768 #half, wrapping arounsd
                    ]

        elif self._state == BTCPStates.CLOSING:
            if fin_flag and ack_flag:
                final_ack = self.build_segment_header(self._seqnum, seqnum + 1, ack_set=True)
                if len(final_ack) < SEGMENT_SIZE:
                    final_ack += b'\x00' * (SEGMENT_SIZE - len(final_ack))
                checksum = self.in_cksum(final_ack)
                final_ack = final_ack[:8] + checksum.to_bytes(2, 'big') + final_ack[10:]
                self._lossy_layer.send_segment(final_ack)
                self._shutdown_finished = True
                self._state = BTCPStates.CLOSED

        self._check_retransmissions()

        logger.debug("lossy_layer_segment_received called")
        #raise_NotImplementedError("No implementation of lossy_layer_segment_received present. Read the comments & code of client_socket.py.")

    def _check_retransmissions(self):
        now = time.monotonic_ns()
        with self._unacked_lock:
            for i, (seq, seg, ts) in enumerate(self._unacked):
                if (now - ts) > self.timeout_nanosecs:
                    self._lossy_layer.send_segment(seg)
                    self._unacked[i] = (seq, seg, now)

    def lossy_layer_tick(self):
        """Called by the lossy layer whenever no segment has arrived for
        TIMER_TICK milliseconds. Defaults to 100ms, can be set in constants.py.

        NOTE: Will NOT be called if segments are arriving; do not rely on
        simply counting calls to this method for an accurate timeout. If 10
        segments arrive, each 99 ms apart, this method will NOT be called for
        over a second!

        The primary use for this method is to be able to do things in the
        "network thread" even while no segments are arriving -- which would
        otherwise trigger a call to lossy_layer_segment_received.

        For example, checking for timeouts on acknowledgement of previously
        sent segments -- to trigger retransmission -- should work even if no
        segments are being received. Although you can't count these ticks
        themselves for the timeout, you can trigger the check from here.

        You will probably see some code duplication of code that doesn't handle
        the incoming segment among lossy_layer_segment_received and
        lossy_layer_tick. That kind of duplicated code would be a good
        candidate to put in a helper method which can be called from either
        lossy_layer_segment_received or lossy_layer_tick.
        """
        logger.debug("lossy_layer_tick called")
        if self._state == BTCPStates.CLOSED:
            return
        self._check_retransmissions()
 #this is temporary, just for the basic test outputs
        #raise_NotImplementedError("Only rudimentary implementation of lossy_layer_tick present. Read the comments & code of client_socket.py, then remove the NotImplementedError.")

        # Actually send all chunks available for sending.
        # Relies on an eventual exception to break from the loop when no data
        # is available.
        # You should eventually for flow cotrol  be checking whether there's space in the window as well,
        # for reliable data transfer be storing the segments for retransmission somewhere.
        """try:
            while True:
                logger.debug("Getting chunk from buffer.")
                chunk = self._sendbuf.get_nowait()
                datalen = len(chunk)
                logger.debug("Got chunk with length %i:", datalen)
                logger.debug(chunk)
                if datalen < PAYLOAD_SIZE:
                    logger.debug("Padding chunk to full size")
                    chunk = chunk + b'\x00' * (PAYLOAD_SIZE - datalen)
                logger.debug("Building segment from chunk.")
                segment = (self.build_segment_header(self._seqnum, 0, length=datalen)
                           + chunk)
                logger.info("Sending segment.")
                self._lossy_layer.send_segment(segment)
        except queue.Empty:
            logger.info("No (more) data was available for sending right now.")"""



    ###########################################################################
    ### You're also building the socket API for the applications to use.    ###
    ### The following section is the interface between the application      ###
    ### layer and the transport layer. Applications call these methods to   ###
    ### connect, shutdown (disconnect), send data, etc. Conceptually, this  ###
    ### happens in "the application thread".                                ###
    ###                                                                     ###
    ### Note that because this is the client socket, and our (initial)      ###
    ### implementation of bTCP is one-way reliable data transfer, there is  ###
    ### no recv() method available to the applications. You should still    ###
    ### be able to receive segments on the lossy layer, however, because    ###
    ### of acknowledgements and synchronization. You should implement that  ###
    ### above (in lossy_layer_...)                                          ###
    ###########################################################################

    def connect(self):
        """Perform the bTCP three-way handshake to establish a connection.

        connect should *block* (i.e. not return) until the connection has been
        successfully established or the connection attempt is aborted. You will
        need some coordination between the application thread and the network
        thread for this, because the syn/ack from the server will be received
        in the network thread.

        Hint: assigning to a boolean or enum attribute in thread A and reading
        it in a loop in thread B (preferably with a short sleep to avoid
        wasting a lot of CPU time) ensures that thread B will wait until the
        boolean or enum has the expected value. You can also put some kind of
        "signal" (e.g. BTCPSignals.CONNECT, or BTCPStates.FIN_SENT) in a Queue,
        and use a blocking get() on the other side to receive that signal.

        Since Python uses duck typing, and Queues can handle mixed types,
        you could even use the same queue to send a "connect signal", then
        all data chunks, then a "shutdown signal", into the network thread.
        That will take some tricky handling, however.

        We do not think you will need more advanced thread synchronization in
        this project.
        """
        logger.debug("connect called")
        #raise_NotImplementedError("No implementation of connect present. Read the comments & code of client_socket.py.")
        self._handshake_finished = False
        self._state = BTCPStates.SYN_SENT
        time.sleep(0.05)
        syn_seg = self.build_segment_header(self._seqnum, 0, syn_set=True)
        #syn_seg = syn_seg.ljust(SEGMENT_SIZE, b'\x00')
        cksum = BTCPSocket.in_cksum(syn_seg)
        syn_seg = self.build_segment_header(self._seqnum, 0, syn_set=True, checksum=cksum)
        syn_seg = syn_seg.ljust(SEGMENT_SIZE, b'\x00')
        self._lossy_layer.send_segment(syn_seg)
        logger.info(f"SYN sent with seqnum: {self._seqnum} size: {len(syn_seg)}")
        while not self._handshake_finished:
            time.sleep(0.01)



    def send(self, data):
        """Send data originating from the application in a reliable way to the
        server.

        This method should *NOT* block waiting for acknowledgement of the data.


        You are free to implement this however you like, but the following
        explanation may help to understand how sockets *usually* behave and you
        may choose to follow this concept as well:

        The way this usually works is that "send" operates on a "send buffer".
        Once (part of) the data has been successfully put "in the send buffer",
        the send method returns the number of bytes it was able to put in the
        buffer. The actual sending of the data, i.e. turning it into segments
        and sending the segments into the lossy layer, happens *outside* of the
        send method (e.g. in the network thread).
        If the socket does not have enough buffer space available, it is up to
        the application to retry sending the bytes it was not able to buffer
        for sending.

        Again, you should feel free to deviate from how this usually works.
        However, you should *not* deviate from the behaviour of returning the
        amount of bytes you were actually able to send, regardless of whether
        you use a send buffer or actually send the segments here.

        Note that our rudimentary implementation here already chunks the data
        in maximum 1008-byte bytes objects because that's the maximum a segment
        can carry. If a chunk is smaller we do *not* pad it here, that gets
        done later.
        """
        logger.debug("send called")
        #raise_NotImplementedError("Only rudimentary implementation of send present. Read the comments & code of client_socket.py, then remove the NotImplementedError.")

        # Example with a finite buffer: a queue with at most 1000 chunks,
        # for a maximum of 985KiB data buffered to get turned into packets.
        # See BTCPSocket__init__() in btcp_socket.py for its construction.
        datalen = len(data)
        logger.debug("%i bytes passed to send", datalen)
        sent_bytes = 0
        logger.info("Queueing data for transmission")
        try:
            while sent_bytes < datalen:
                logger.debug("Cumulative data queued: %i bytes", sent_bytes)

                # Wait for window space
                while True:
                    with self._unacked_lock:
                        in_transit = len(self._unacked)
                    if in_transit < self._window:
                        break
                    time.sleep(0.001)

                # Slide over data using sent_bytes. Reassignments to data are
                # too expensive when data is large.
                chunk = data[sent_bytes:sent_bytes+PAYLOAD_SIZE]
                segment = self.build_segment_header(self._seqnum, self._acknum, ack_set=True, length=len(chunk)) + chunk
                logger.debug("Putting chunk in send queue.")
                #self._sendbuf.put_nowait(chunk)
                if len(segment) < SEGMENT_SIZE:
                    segment += b'\x00' * (SEGMENT_SIZE - len(segment))
                checksum = self.in_cksum(segment)
                logger.debug(f"segment len={len(segment)}, checksum={hex(checksum)}")
                segment = segment[:8] + checksum.to_bytes(2, 'big') + segment[10:]
                logger.debug(f"sending seqnum={self._seqnum}, checksum={hex(checksum)}")
                

                with self._unacked_lock:
                    self._unacked.append((self._seqnum, segment, time.monotonic_ns()))

                self._lossy_layer.send_segment(segment)
                self._seqnum += len(chunk)
                self._seqnum = self._seqnum % 65536
                sent_bytes += len(chunk)
        except queue.Full:
            logger.info("Send queue full.")
        logger.info("Managed to queue %i out of %i bytes for transmission",
                    sent_bytes,
                    datalen)
        return sent_bytes


    def shutdown(self):
        """Perform the bTCP three-way finish to shutdown the connection.

        shutdown should *block* (i.e. not return) until the connection has been
        successfully terminated or the disconnect attempt is aborted. You will
        need some coordination between the application thread and the network
        thread for this, because the fin/ack from the server will be received
        in the network thread.
        """
        logger.debug("shutdown called")
        self._shutdown_finished = False

        deadline = time.monotonic() + self.timeout_secs * 3
        while True:
            with self._unacked_lock:
                if len(self._unacked) == 0:
                    break
            if time.monotonic() > deadline:
                break
            time.sleep(0.01)

        fin_seg = self.build_segment_header(self._seqnum, self._acknum, fin_set=True)
        if len(fin_seg) < SEGMENT_SIZE:
            fin_seg += b'\x00' * (SEGMENT_SIZE - len(fin_seg))
        checksum = self.in_cksum(fin_seg)
        fin_seg = fin_seg[:8] + checksum.to_bytes(2, 'big') + fin_seg[10:]
        self._lossy_layer.send_segment(fin_seg)
        self._state = BTCPStates.CLOSING

        deadline = time.monotonic() + self.timeout_secs * 2
        while not self._shutdown_finished:
            if time.monotonic() > deadline:
                self._state = BTCPStates.CLOSED
                break
            time.sleep(0.01)
        # We're guessing the server will timeout in timeout_secs seconds,
        # and that we will have enough time in the remaining .5 * timeout_secs
        # to send anything the application layers requests.
        #
        # This, of course, needs to be replaced with a proper connection 
        # termination handshake.
        #raise_NotImplementedError("No implementation of shutdown present. Read the comments & code of client_socket.py.")


    def close(self):
        """Cleans up any internal state by at least destroying the instance of
        the lossy layer in use. Also called by the destructor of this socket.

        Do not confuse with shutdown, which disconnects the connection.
        close destroys *local* resources, and should only be called *after*
        shutdown.

        Probably does not need to be modified, but if you do, be careful to
        gate all calls to destroy resources with checks that destruction is
        valid at this point -- this method will also be called by the
        destructor itself. The easiest way of doing this is shown by the
        existing code:
            1. check whether the reference to the resource is not None.
                2. if so, destroy the resource.
            3. set the reference to None.
        """
        logger.debug("close called")
        ll = getattr(self, "_lossy_layer", None)
        if ll != None:
            ll.destroy()
            self._lossy_layer = None


    def __del__(self):
        """Destructor. Do not modify."""
        logger.debug("__del__ called")
        self.close()
