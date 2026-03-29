from btcp.btcp_socket import BTCPSocket, BTCPStates, raise_NotImplementedError
from btcp.lossy_layer import LossyLayer
from btcp.constants import *

import queue
import logging
import random
import time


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
        self._client_isn = self._seqnum
        self._next_seqnum = self._seqnum + 1   # SYN consumes 1 seq number
        self._send_base = self._next_seqnum

        self._acknum = 0
        self._peer_window = 1

        self._pending_syn = None
        self._pending_fin = None
        self._control_last_sent = None
        self._control_retries = 0
        self._max_retries = 5

        self._handshake_finished = False
        self._shutdown_finished = False

        self._unacked = {}   # seqnum -> {"segment": ..., "length": ..., "time": ...}
        
        self._lossy_layer.start_network_thread()

        logger.info("Socket initialized with sendbuf size 1000")

    def _segments_in_flight(self):
        return len(self._unacked)
    
    def _try_send_data(self):
        # Send buffered data if allowed by window
        while self._state == BTCPStates.ESTABLISHED and self._segments_in_flight() < self._peer_window:
            try:
                payload = self._sendbuf.get_nowait()
            except queue.Empty:
                return

            seq = self._next_seqnum
            segment = self.make_segment(
                seqnum=seq,
                acknum=self._acknum,
                ack=True,
                window=0,
                payload=payload
            )
            self._lossy_layer.send_segment(segment)
            self._unacked[seq] = {
                "segment": segment,
                "length": len(payload),
                "time": time.monotonic_ns(),
            }
            self._next_seqnum += len(payload)

    def _handle_ack(self, acknum, advertised_window):
        self._peer_window = advertised_window

        removed_any = False

        for seq in sorted(list(self._unacked.keys())):
            entry = self._unacked[seq]
            seg_end = self.wrap16(seq + entry["length"])
            if seg_end == acknum:
                del self._unacked[seq]
                removed_any = True
            elif self.wrap16(seq) == acknum:
                break

        if self._unacked:
            self._send_base = min(self._unacked.keys())
        else:
            self._send_base = self._next_seqnum

        if removed_any:
            self._try_send_data()

    def _check_timers(self):
        # check retransmission timers
        now = time.monotonic_ns()

        # Control segment retransmissions: SYN / FIN
        if self._state in (BTCPStates.SYN_SENT, BTCPStates.FIN_SENT):
            if self._control_last_sent is not None and now - self._control_last_sent > self.timeout_nanosecs:
                self._control_retries += 1
                if self._control_retries > self._max_retries:
                    logger.warning("Control retries exceeded")
                    self._state = BTCPStates.CLOSED
                    return

                if self._state == BTCPStates.SYN_SENT and self._pending_syn is not None:
                    self._lossy_layer.send_segment(self._pending_syn)
                    self._control_last_sent = now

                elif self._state == BTCPStates.FIN_SENT and self._pending_fin is not None:
                    self._lossy_layer.send_segment(self._pending_fin)
                    self._control_last_sent = now

        # Data retransmissions
        for seq in sorted(self._unacked.keys()):
            entry = self._unacked[seq]
            if now - entry["time"] > self.timeout_nanosecs:
                logger.debug("Retransmitting outstanding data from seq %s", seq)
                for s in sorted(self._unacked.keys()):
                    self._lossy_layer.send_segment(self._unacked[s]["segment"])
                    self._unacked[s]["time"] = now
                break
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

        logger.debug("lossy_layer_segment_received called")

        if not self.verify_checksum(segment):
            logger.debug("Dropping corrupt segment")
            self._check_timers()
            return

        seqnum, acknum, syn_flag, ack_flag, fin_flag, window, length, checksum, payload = self.parse_segment(segment)

        # Ignore SYN after established
        if self._state == BTCPStates.ESTABLISHED and syn_flag:
            logger.debug("Ignoring invalid SYN in ESTABLISHED")
            self._check_timers()
            return

        if self._state == BTCPStates.SYN_SENT:
            if syn_flag and ack_flag and acknum == self.wrap16(self._client_isn + 1):
                self._acknum = seqnum + 1
                self._peer_window = window

                final_ack = self.make_segment(
                    seqnum=self._next_seqnum,
                    acknum=self._acknum,
                    ack=True,
                    window=0
                )
                self._lossy_layer.send_segment(final_ack)

                self._state = BTCPStates.ESTABLISHED
                self._handshake_finished = True
                logger.info("Handshake complete")

        elif self._state == BTCPStates.ESTABLISHED:
            if ack_flag:
                self._handle_ack(acknum, window)

        elif self._state == BTCPStates.FIN_SENT:
            # FIN consumes one seq number
            if fin_flag and ack_flag and acknum == self.wrap16(self._next_seqnum + 1):
                self._acknum = seqnum + 1
                final_ack = self.make_segment(
                    seqnum=self._next_seqnum + 1,
                    acknum=self._acknum,
                    ack=True,
                    window=0
                )
                self._lossy_layer.send_segment(final_ack)
                self._shutdown_finished = True
                self._state = BTCPStates.CLOSED
                logger.info("Shutdown complete")

        self._try_send_data()
        self._check_timers()
        #raise_NotImplementedError("No implementation of lossy_layer_segment_received present. Read the comments & code of client_socket.py.")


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
        self._try_send_data()
        self._check_timers()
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

        if self._state != BTCPStates.CLOSED:
            raise RuntimeError("connect called while not CLOSED")

        self._state = BTCPStates.SYN_SENT
        self._handshake_finished = False
        self._control_retries = 0

        self._pending_syn = self.make_segment(
            seqnum=self._client_isn,
            acknum=0,
            syn=True,
            window=0
        )
        self._lossy_layer.send_segment(self._pending_syn)
        self._control_last_sent = time.monotonic_ns()

        deadline = time.monotonic() + self.timeout_secs

        while not self._handshake_finished:
            if self._state == BTCPStates.CLOSED:
                raise TimeoutError()
            if time.monotonic() > deadline:
                self._state = BTCPStates.CLOSED
                raise TimeoutError()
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

        if self._state != BTCPStates.ESTABLISHED:
            raise RuntimeError("send called while not ESTABLISHED")

        sent_bytes = 0
        datalen = len(data)

        while sent_bytes < datalen:
            chunk = bytes(data[sent_bytes:sent_bytes + PAYLOAD_SIZE])
            try:
                self._sendbuf.put_nowait(chunk)
                sent_bytes += len(chunk)
            except queue.Full:
                break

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

        if self._state != BTCPStates.ESTABLISHED:
            raise RuntimeError("shutdown called while not ESTABLISHED")

        deadline = time.monotonic() + self.timeout_secs

        # Wait until all queued and in-flight data is done
        while (not self._sendbuf.empty() or self._unacked) and time.monotonic() < deadline:
            time.sleep(0.01)

        if not self._sendbuf.empty() or self._unacked:
            self._state = BTCPStates.CLOSED
            raise TimeoutError()

        self._state = BTCPStates.FIN_SENT
        self._shutdown_finished = False
        self._control_retries = 0

        fin_seq = self._next_seqnum
        self._pending_fin = self.make_segment(
            seqnum=fin_seq,
            acknum=self._acknum,
            fin=True,
            window=0
        )
        self._lossy_layer.send_segment(self._pending_fin)
        self._control_last_sent = time.monotonic_ns()

        deadline = time.monotonic() + self.timeout_secs
        while not self._shutdown_finished:
            if self._state == BTCPStates.CLOSED and self._shutdown_finished:
                break
            if self._state == BTCPStates.CLOSED and not self._shutdown_finished:
                raise TimeoutError()
            if time.monotonic() > deadline:
                self._state = BTCPStates.CLOSED
                raise TimeoutError()
            time.sleep(0.01)

        self._state = BTCPStates.CLOSED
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
