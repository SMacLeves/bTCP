import struct
import logging
import random
from enum import IntEnum
from btcp.constants import HEADER_SIZE, SEGMENT_SIZE


logger = logging.getLogger(__name__)

class BTCPStates(IntEnum):
    """Enum class that helps you implement the bTCP state machine.

    Don't use the integer values of this enum directly. Always refer to them as
    BTCPStates.CLOSED etc.

    These states are NOT exhaustive! We left out at least one state that you
    will need to implement the bTCP state machine correctly. The intention of
    this enum is to give you some idea for states and how simple the
    transitions between them are.

    Feel free to implement your state machine in a different way, without
    using such an enum.
    """
    CLOSED      = 0
    ACCEPTING   = 1
    SYN_SENT    = 2
    SYN_RCVD    = 3
    ESTABLISHED = 4 # There's an obvious state that goes here. Give it a name.
    FIN_SENT    = 5
    CLOSING     = 6
   # __          = 7  If you need more states, extend the Enum like this.


class BTCPSignals(IntEnum):
    """Enum class that you can use to signal from the Application thread
    to the Network thread.

    For example, rather than explicitly change state in the Application thread,
    you could put one of these in a variable that the network thread reads the
    next time it ticks, and handles the state change in the network thread.
    """
    ACCEPT = 1
    CONNECT = 2
    SHUTDOWN = 3


class BTCPSocket:
    """Base class for bTCP client and server sockets. Contains static helper
    methods that will definitely be useful for both sending and receiving side.
    """
    MAX_SEQ = 2**16

    def __init__(self, window, timeout, isn):
        logger.debug("__init__ called")
        self._window = window
        self._timeout_secs = timeout
        self._state = BTCPStates.CLOSED

        if isn==None:
            isn = random.randint(0,0xffff)
        self._seqnum = isn

        #raise_NotImplementedError("Check btcp_socket.py's BTCPStates enum. We left out some states you will need.")
        logger.debug("Socket initialized with window %i and timeout %i secs and isn %i",
                     self._window, self._timeout_secs, isn)

    @property
    def timeout_secs(self):
        return self._timeout_secs

    @property
    def timeout_nanosecs(self):
        return self._timeout_secs * 1_000_000_000


    @staticmethod
    def in_cksum(segment):
        """Compute the internet checksum of the segment given as argument.
        Consult lecture 3 for details.

        Our bTCP implementation always has an even number of bytes in a segment.

        Remember that, when computing the checksum value before *sending* the
        segment, the checksum field in the header should be set to 0x0000, and
        then the resulting checksum should be put in its place.
        """
        logger.debug("in_cksum() called")
        checksum = 0x0000
        for i in range(0, len(segment), 2):
            word = (segment[i] << 8) + segment[i+1] 
            checksum += word
            checksum = (checksum & 0xffff) + (checksum >> 16)
        checksum = ~checksum & 0xffff #& 0xffff just to handle if the num would be negative, ergo couldnt fit in 16b
        return checksum

        #raise_NotImplementedError("No implementation of in_cksum present. Read the comments & code of btcp_socket.py.")


    @staticmethod
    def verify_checksum(segment):
        """Verify that the checksum indicates is an uncorrupted segment.

        Mind that you change *what* signals that to the correct value(s),
        that is, be sure to change the "0xABCD" below.
        """
        logger.debug("verify_cksum() called")

        return BTCPSocket.in_cksum(segment) == 0x0000


    @staticmethod
    def build_segment_header(seqnum, acknum,
                             syn_set=False, ack_set=False, fin_set=False,
                             window=0x01, length=0, checksum=0):
        """Pack the method arguments into a valid bTCP header using struct.pack

        This method is given because historically students had a lot of trouble
        figuring out how to pack and unpack values into / out of the header.
        We have *not* provided an implementation of the corresponding unpack
        method (see below), so inspect the code, look at the documentation for
        struct.pack, and figure out what this does, so you can implement the
        unpack method yourself.

        Of course, you are free to implement it differently, as long as you
        do so correctly *and respect the network byte order*. However, you are
        not allowed to change the SYN, ACK, and FIN flag locations in the flags
        byte.

        The method is written to have sane defaults for the arguments, so
        you don't have to always set all flags explicitly true/false, or give
        a checksum of 0 when creating the header for checksum computation.
        """
        logger.debug("build_segment_header() called")
        flag_byte = syn_set << 2 | ack_set << 1 | fin_set
        logger.debug("build_segment_header() done")
        return struct.pack("!HHBBHH",
                           seqnum, acknum, flag_byte, window, length, checksum)


    @staticmethod
    def unpack_segment_header(header):
        """Unpack the individual bTCP header field values from the header.

        Remember that Python supports multiple return values through automatic
        tupling, so it's easy to simply return all of them in one go rather
        than make a separate method for every individual field.
        """


        logger.debug("unpack_segment_header() called")
        seqnum, acknum, flag_byte, window, length, checksum = struct.unpack("!HHBBHH", header)
        syn_set = (flag_byte & (1 << 2)) != 0
        ack_set = (flag_byte & (1 << 1)) != 0
        fin_set = (flag_byte & (1 << 0)) != 0
        #raise_NotImplementedError("No implementation of unpack_segment_header present. Read the comments & code of btcp_socket.py. You should really implement the packing / unpacking of the header into field values before doing anything else!")
        logger.debug("unpack_segment_header() done")
        return seqnum, acknum, syn_set, ack_set, fin_set, window, length, checksum
    
    

    @staticmethod
    def wrap16(value):
        return value % BTCPSocket.MAX_SEQ
    
    def make_segment(self, seqnum, acknum=0,
                     syn=False, ack=False, fin=False,
                     window=0, payload=b""):
        seqnum = self.wrap16(seqnum)
        acknum = self.wrap16(acknum)
        
        header = self.build_segment_header(
            seqnum=seqnum,
            acknum=acknum,
            syn_set=syn,
            ack_set=ack,
            fin_set=fin,
            window=window,
            length=len(payload),
            checksum=0
        )

        segment = header + payload
        if len(segment) < SEGMENT_SIZE:
            segment += b'\x00' * (SEGMENT_SIZE - len(segment))

        checksum = self.in_cksum(segment)

        header = self.build_segment_header(
            seqnum=seqnum,
            acknum=acknum,
            syn_set=syn,
            ack_set=ack,
            fin_set=fin,
            window=window,
            length=len(payload),
            checksum=checksum
        )

        return header + payload + b'\x00' * (SEGMENT_SIZE - HEADER_SIZE - len(payload))
    
    def parse_segment(self, segment):
        seqnum, acknum, syn_flag, ack_flag, fin_flag, window, length, checksum = \
            self.unpack_segment_header(segment[:HEADER_SIZE])
        payload = segment[HEADER_SIZE:HEADER_SIZE + length]
        return seqnum, acknum, syn_flag, ack_flag, fin_flag, window, length, checksum, payload



# Ignore the following code;  we use this to test the bTCP project.
__suppress_nie = False

def raise_NotImplementedError(msg):
    if __suppress_nie:
        logger.warn(f"Suppressed NotImplementedError({repr(msg)})")
    else:
        raise NotImplementedError(msg)

