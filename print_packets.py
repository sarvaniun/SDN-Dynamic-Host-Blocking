from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER, CONFIG_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, icmp, arp #translators that help ryu understand the bits and bytes of a packet
import time

class PrintPackets(app_manager.RyuApp): #PrintPackets is the name of my ryu app
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(PrintPackets, self).__init__(*args, **kwargs)
        self.packet_counts = {}
        self.last_reset_time = time.time()
        self.time_window = 5 #how much time interval to give to refresh counts
        self.threshold = 10 #packets per window... in 5 seconds if more than 10 from one ip only, then block

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        #install the "Table-Miss" flow entry
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        
        #this tells the switch: "Send everything unknown to the controller!"
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(datapath=datapath, priority=0,
                                match=match, instructions=inst)
        datapath.send_msg(mod)
        self.logger.info("Switch %s connected and Table-Miss flow installed!", datapath.id)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        parser = datapath.ofproto_parser
        in_port=msg.match['in_port']

        pkt = packet.Packet(msg.data) #translates gibberish 1 and 0 to python obj we can talk to. this is our parsed packet - nice organised version of that gibberish
        eth = pkt.get_protocol(ethernet.ethernet) #searching through pkt for a specific layer. Is there an ethernet header in here? i.e the outer envelope that has MAC address. if it finds one, gets stored here in eth, else it is empty(None)
        a = pkt.get_protocol(arp.arp)
        if a:
            self.logger.info("I see an ARP request for %s", a.dst_ip)
        ip = pkt.get_protocol(ipv4.ipv4) #is there an ip header inside the ip ethernet envelope? inner letter that has ip addresses like 10.0.0.1. ip address gets stored here. 
        if ip:
            self.logger.info("I see an IP packet from %s to %s", ip.src, ip.dst)
            ip_src = ip.src
            current_time = time.time()
            elapsed = current_time - self.last_reset_time
            if elapsed > self.time_window:
                #if more than 5 seconds passed,then clr counts
                self.logger.info("More than 5 seconds passed. Reset counters.")
                self.packet_counts.clear()
                self.last_reset_time = current_time
            self.packet_counts[ip_src] = self.packet_counts.get(ip_src, 0)+1
            self.logger.info("Host %s sent %s pkts", ip_src, self.packet_counts[ip_src])
            if self.packet_counts[ip_src] > self.threshold:
                self.logger.info("Threshold exceeded! %d pkts sent in 5 seconds by host %s. Blocking it.", self.packet_counts[ip_src], ip_src)
                self.block_host(datapath, ip_src)
                return
            
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        #Use OFP_NO_BUFFER to ensure the data is sent correctly
        #If we don't know where the host is, send the packet out of all ports except the one it came in on (Flooding)
        actions = [parser.OFPActionOutput(ofproto.OFPP_FLOOD)] 
        out = parser.OFPPacketOut(
            datapath=datapath, 
            buffer_id=ofproto.OFP_NO_BUFFER, # Use this instead of msg.buffer_id
            in_port=in_port, 
            actions=actions, 
            data=msg.data)
        datapath.send_msg(out)
    
    def block_host(self, datapath, ip_src):
        parser = datapath.ofproto_parser
        self.logger.info("CRITICAL: Blocking all traffic from %s!", ip_src)
        #0x0800 is the hex code to indicate that it is ipv4
        match = parser.OFPMatch(eth_type=0x0800, ipv4_src=ip_src)
        actions = [] #empty actions list, so DROP
        self.add_flow(datapath, 100, match, actions, idle_timeout=30)

    def add_flow(self, datapath, priority, match, actions, idle_timeout=0, hard_timeout = 0):
        #datapath - id of the switch we're talking to
        #priority - if rules match the same packet, which one wins ? higher number = higher priority
        #match - the if condition
        #actions - then result
        #first you take the ofp, parser from the datapath
        #then give instructions to switch on what actions to take when u see match
        ofproto = datapath.ofproto #take the ofp 
        parser = datapath.ofproto_parser #take the parser from ofp
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)] #inst is short for instructions, and applly_actions is a formal way of telling switch, "i want u to do these actions immediately when u see a matching packet"
        mod = parser.OFPFlowMod(datapath=datapath, priority=priority, match=match, instructions=inst, idle_timeout=idle_timeout, hard_timeout=hard_timeout) #short for flow modification. it creates a command msg. packing match, prio, ins, timeout into a single digital order form
        datapath.send_msg(mod) #send button that puses order form across the wire to the switch 
        #ex:idle_timeout=10 -> if no one uses this rule for 10 secs, delete it
        #ex: hard timeout=60 -> delete this rule in 60 secs no matter what