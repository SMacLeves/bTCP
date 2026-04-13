from btcp.btcp_socket import BTCPSocket, BTCPStates, BTCPSignals, raise_NotImplementedError
from btcp.lossy_layer import LossyLayer
from btcp.constants import *

import queue
import time
import struct
import logging
import random


logger = logging.getLogger(__name__)


class BTCPServerSocket(BTCPSocket):
    """bTCP server socket
    A server application makes use of the services provided by bTCP by calling
    accept, recv, and close.

    You're implementing the transport layer, exposing it to the application
    layer as a (variation on) socket API. Do note, however, that this socket
    as presented is *always* in "listening" state, and handles the client's
    connection in the same socket. You do not have to implement a separate
    listen socket. If you get everything working, you may do so for some extra
    credit.

    To implement the transport layer, you also need to interface with the
    network (lossy) layer. This happens by both calling into it
    (LossyLayer.send_segment) and providing callbacks for it
    (BTCPServerSocket.lossy_layer_segment_received, lossy_layer_tick).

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
        """Constructor for the bTCP server socket. Allocates local resources
        and starts an instance of the Lossy Layer.
        """
        logger.debug("__init__() called.")
        super().__init__(window, timeout, isn)
        self._lossy_layer = LossyLayer(self, SERVER_IP, SERVER_PORT, CLIENT_IP, CLIENT_PORT)

        # The data buffer used by lossy_layer_segment_received to move data
        # from the network thread into the application thread. Bounded in size.
        # If data overflows the buffer it will get lost -- that's what window
        # size negotiation should solve.
        # For this rudimentary implementation, we simply hope receive manages
        # to be faster than send.
        self._recvbuf = queue.Queue(maxsize=1000)
        logger.info("Socket initialized with recvbuf size 1000")

        # Make sure the example timer exists from the start.
        self._expected_seqnum = 0
        self._reorder_buffer = {}
        self._fin_received = False
        self._example_timer = None
        self._lossy_layer.start_network_thread()


    ###########################################################################
    ### The following section is the interface between the transport layer  ###
    ### and the lossy (network) layer. When a segment arrives, the lossy    ###
    ### layer will call the lossy_layer_segment_received method "from the   ###
    ### network thread". In that method you should handle the checking of   ###
    ### the segment, and take other actions that should be taken upon its   ###
    ### arrival, like acknowledging the segment and making the data         ###
    ### available for the application thread that calls to recv can return  ###
    ### the data.                                                           ###
    ###                                                                     ###
    ### Of course you can implement this using any helper methods you want  ###
    ### to add.                                                             ###
    ###                                                                     ###
    ### Since the implementation is inherently multi-threaded, you should   ###
    ### use a Queue, not a List, to transfer the data to the application    ###
    ### layer thread: Queues are inherently threadsafe, Lists are not.      ###
    ###########################################################################

    def lossy_layer_segment_received(self, segment):
        """Called by the lossy layer whenever a segment arrives.

        Things you should expect to handle here (or in helper methods called
        from here):
            - checksum verification (and deciding what to do if it fails)
            - receiving syn and client's ack during handshake
            - receiving segments and sending acknowledgements for them,
              making data from those segments available to application layer
            - receiving fin and client's ack during termination
            - any other handling of the header received from the client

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
        logger.debug("lossy_layer_segment_received called")
        logger.debug(f"current state: {self._state}")
        #logger.debug(segment)
        #raise_NotImplementedError("Only rudimentary implementation of lossy_layer_segment_received present. Read the comments & code of server_socket.py, then remove the NotImplementedError.")

        logger.debug(f"received segment len={len(segment)}, checksum field={segment[8:10].hex()}") 
        logger.debug(f"received seqnum={segment[0:2].hex()}, checksum field={segment[8:10].hex()}")

        if not self.verify_checksum(segment):
            logger.info("checksum failed") # placeholder, probably discarding the segment is the best as the pdf says
            return
        
        match self._state:
            case BTCPStates.CLOSED:
                self._closed_segment_received(segment)
            case BTCPStates.CLOSING:
                self._closing_segment_received(segment)
            case _:
                self._other_segment_received(segment)

        self._expire_timers()
        return


    def _closed_segment_received(self, segment):
        """Helper method handling received segment in CLOSED state
        """
        logger.debug("_closed_segment_received called")
        logger.warning("Segment received in CLOSED state.")
        logger.warning("Normally we wouldn't process this, but the "
                       "rudimentary implementation never leaves the CLOSED "
                       "state.")
        seqnum, acknum, syn_flag, ack_flag, fin_flag, window, length, checksum = self.unpack_segment_header(segment[:10])

        if syn_flag:
            logger.info("SYN received from client")
            self._acknum = seqnum + 1
            self._expected_seqnum = seqnum + 1
            self._seqnum = self._seqnum % 65536
            self._reorder_buffer.clear()
            self._fin_received = False
            self._seqnum = random.randint(0, 0xFFFF)

            handshake_segment = self.build_segment_header(self._seqnum,self._acknum,syn_set=True,ack_set=True)
            if len(handshake_segment) < SEGMENT_SIZE:
                handshake_segment += b'\x00' * (SEGMENT_SIZE - len(handshake_segment))
            checksum = self.in_cksum(handshake_segment)
            handshake_segment = handshake_segment[:8] + checksum.to_bytes(2, 'big') + handshake_segment[10:]
            self._lossy_layer.send_segment(handshake_segment)

            self._state = BTCPStates.SYN_RCVD
            logger.info("SYN-ACK sent")
        logger.debug(f"current state: {self._state}")


     
        


    def _closing_segment_received(self, segment):
        """Helper method handling received segment in CLOSING state

        Currently solely for demonstration purposes.
        """
        logger.debug("_closing_segment_received called")
        logger.info("Segment received in CLOSING state.")
        logger.info("This needs to be properly implemented. "
                    "Currently only here for demonstration purposes.")


    def _other_segment_received(self, segment):
        """Helper method handling received segment in any other state

        Currently solely for demonstration purposes.
        """
        #i'm not sure this is supposed to be here, because of the comment above, because of the functionality of _closed_segment_received() this is a temporary solution.
        seqnum, acknum, syn_flag, ack_flag, fin_flag, window, length, checksum = self.unpack_segment_header(segment[:10])
        
        if self._state == BTCPStates.SYN_RCVD and ack_flag:
            self._state = BTCPStates.ESTABLISHED
            logger.debug(f"current state: {self._state}") 
            return #the sequence actually counts here, if this early return wouldn't be here, it would send a false ACK again, it would result in an infinite loop
        
        if fin_flag:
            fin_ack = self.build_segment_header(self._seqnum, seqnum + 1, ack_set=True, fin_set=True)
            if len(fin_ack) < SEGMENT_SIZE:
                fin_ack += b'\x00' * (SEGMENT_SIZE - len(fin_ack))
            checksum = self.in_cksum(fin_ack)
            fin_ack = fin_ack[:8] + checksum.to_bytes(2, 'big') + fin_ack[10:]
            self._lossy_layer.send_segment(fin_ack)
            self._state = BTCPStates.CLOSED
            return
        
        payload = segment[HEADER_SIZE : HEADER_SIZE + length]

        if seqnum == self._expected_seqnum:
            if payload:
                try:
                    self._recvbuf.put_nowait(payload)
                except queue.Full:
                    logger.warning("receive buffer full")
            self._expected_seqnum = (seqnum + length) % 65536

            while self._expected_seqnum in self._reorder_buffer:
                buffered = self._reorder_buffer.pop(self._expected_seqnum)
                try:
                    self._recvbuf.put_nowait(buffered)
                except queue.Full:
                    logger.warning("receive buffer full")
                self._expected_seqnum = (self._expected_seqnum + len(buffered)) % 65536


        elif seqnum > self._expected_seqnum:
            if seqnum not in self._reorder_buffer and payload:
                self._reorder_buffer[seqnum] = payload

        ack_segment = self.build_segment_header(self._seqnum, self._expected_seqnum, ack_set=True)
        if len(ack_segment) < SEGMENT_SIZE:
            ack_segment += b'\x00' * (SEGMENT_SIZE - len(ack_segment))
        checksum = self.in_cksum(ack_segment)
        ack_segment = ack_segment[:8] + checksum.to_bytes(2, 'big') + ack_segment[10:]
        self._lossy_layer.send_segment(ack_segment)
        


    def lossy_layer_tick(self):
        """Called by the lossy layer whenever no segment has arrived for
        TIMER_TICK milliseconds. Defaults to 100ms, can be set in constants.py.

        NOTE: Will NOT be called if segments are arriving; do not rely on
        simply counting calls to this method for an accurate timeout. If 10
        segments arrive, each 99 ms apart, this method will NOT be called for
        over a second!

        The primary use for this method is to be able to do things in the
        "network thread" even while no segments are arriving -- which would
        otherwise trigger a call to lossy_layer_segment_received. On the server
        side, you may find you have no actual need for this method. Or maybe
        you do. See if it suits your implementation.

        You will probably see some code duplication of code that doesn't handle
        the incoming segment among lossy_layer_segment_received and
        lossy_layer_tick. That kind of duplicated code would be a good
        candidate to put in a helper method which can be called from either
        lossy_layer_segment_received or lossy_layer_tick.
        """
        logger.debug("lossy_layer_tick called")
        #self._start_example_timer()
        self._expire_timers()
        #pass #temporary, just for the basic tests to pass

        '''if self._state == BTCPStates.SYN_RCVD:
            if not self._example_timer:
                logger.info("timeout in SYN_RCVD")
                self._start_example_timer()
            elif self._state == BTCPStates.ESTABLISHED:
                pass'''
        #raise_NotImplementedError("No implementation of lossy_layer_tick present. Read the comments & code of server_socket.py.")


    # The following two functions show you how you could implement a (fairly
    # inaccurate) but easy-to-use timer.
    # You *do* have to call _expire_timers() from *both* lossy_layer_tick
    # and lossy_layer_segment_received, for reasons explained in
    # lossy_layer_tick.
    def _start_example_timer(self):
        if not self._example_timer:
            logger.debug("Starting example timer.")
            # Time in *nano*seconds, not milli- or microseconds.
            # Using a monotonic clock ensures independence of weird stuff
            # like leap seconds and timezone changes.
            self._example_timer = time.monotonic_ns()
        else:
            logger.debug("Example timer already running.")


    def _expire_timers(self):
        curtime = time.monotonic_ns()
        if not self._example_timer:
            logger.debug("Example timer not running.")
        elif curtime - self._example_timer > self.timeout_nanosecs:
            logger.debug("Example timer elapsed.")
            self._example_timer = None
        else:
            logger.debug("Example timer not yet elapsed.")


    ###########################################################################
    ### You're also building the socket API for the applications to use.    ###
    ### The following section is the interface between the application      ###
    ### layer and the transport layer. Applications call these methods to   ###
    ### accept connections, receive data, etc. Conceptually, this happens   ###
    ### in "the application thread".                                        ###
    ###                                                                     ###
    ### Note that because this is the server socket, and our (initial)      ###
    ### implementation of bTCP is one-way reliable data transfer, there is  ###
    ### no send() method available to the applications. You should still    ###
    ### be able to send segments on the lossy layer, however, because       ###
    ### of acknowledgements and synchronization. You should implement that  ###
    ### above.                                                              ###
    ###########################################################################

    def accept(self):
        """Accept and perform the bTCP three-way handshake to establish a
        connection.

        accept should *block* (i.e. not return) until a connection has been
        successfully established.  You will need some
        coordination between the application thread and the network thread for
        this, because the syn and final ack from the client will be received in
        the network thread.

        Hint: assigning to a boolean or enum attribute in thread A and reading
        it in a loop in thread B (preferably with a short sleep to avoid
        wasting a lot of CPU time) ensures that thread B will wait until the
        boolean or enum has the expected value. You can also put some kind of
        "signal" (e.g. BTCPSignals.CONNECT, or BTCPStates.FIN_SENT) in a Queue,
        and use a blocking get() on the other side to receive that signal.

        We do not think you will need more advanced thread synchronization in
        this project.
        """
        logger.debug("accept called")
        while self._state != BTCPStates.ESTABLISHED:
            time.sleep(0.01)
        #raise_NotImplementedError("No implementation of accept present. Read the comments & code of server_socket.py.")


    def recv(self):
        """Return data that was received from the client to the application in
        a reliable way.

        If no data is available to return to the application, this method
        should block waiting for more data to arrive. If the connection has
        been terminated, this method should return with no data (e.g. an empty
        bytes b'').

        You are free to implement this however you like, but the following
        explanation may help to understand how sockets *usually* behave and you
        may choose to follow this concept as well:

        The way this usually works is that "recv" operates on a "receive
        buffer". Once data has been successfully received and acknowledged by
        the transport layer, it is put "in the receive buffer". A call to recv
        will simply return data already in the receive buffer to the
        application.  If no data is available at all, the method will block
        until at least *some* data can be returned.
        The actual receiving of the data, i.e. reading the segments, sending
        acknowledgements for them, reordering them, etc., happens *outside* of
        the recv method (e.g. in the network thread).
        Because of this blocking behaviour, an *empty* result from recv signals
        that the connection has been terminated.

        Again, you should feel free to deviate from how this usually works,
        e.g. by only returning the next available packet of data instead of
        everything in one go, but you do need to keep the behaviour that an
        *empty* response signals a disconnect.
        """
        logger.debug("recv called")
        #raise_NotImplementedError("Only rudimentary implementation of recv present. Read the comments & code of server_socket.py, then remove the NotImplementedError.")

        # Rudimentary example implementation:
        # Empty the queue in a loop, reading into a larger bytearray object.
        # Once empty, return the data as bytes.
        # If no data is received for the given timeout, a disconnect is assumed.
        # At that point recv returns no data and thereby signals disconnect
        # to the server application.
        # Proper handling should use the bTCP state machine to check that the
        # client has disconnected when a timeout happens, and keep blocking
        # until data has actually been received if it's still possible for
        # data to appear.
        data = bytearray()
        logger.info("Retrieving data from receive queue")
        try:
            # Wait until one segment becomes available in the buffer, or
            # timeout signalling disconnect.
            logger.info("Blocking get for first chunk of data.")
            data.extend(self._recvbuf.get(block=True, timeout=self.timeout_secs)) 
            logger.debug("First chunk of data retrieved.")
            logger.debug("Looping over rest of queue.")
            while True:
                # Empty the rest of the buffer, until queue.Empty exception
                # exits the loop. If that happens, data contains received
                # segments so that will *not* signal disconnect.
                data.extend(self._recvbuf.get_nowait())
                logger.debug("Additional chunk of data retrieved.")
        except queue.Empty:
            logger.debug("Queue emptied or timeout reached")
            pass # (Not break: the exception itself has exited the loop)
        logger.info(data)
        if not data:
            logger.info(f"No data received for {self.timeout_secs} seconds.")
            logger.info("Returning empty bytes to caller, signalling disconnect.")
        return bytes(data)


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
