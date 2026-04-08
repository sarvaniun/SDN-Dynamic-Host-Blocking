from mininet.net import Mininet
from mininet.node import RemoteController
from mininet.cli import CLI

net = Mininet()
c0 = net.addController('c0', controller=RemoteController, ip='127.0.0.1', port=6653)
h1 = net.addHost('h1')
h2 = net.addHost('h2')
s1 = net.addSwitch('s1', protocols='OpenFlow13') #Open flow protocol being used is OpenFlow version 1.3
net.addLink(h1, s1)
net.addLink(h2, s1)
net.start()
CLI(net)
net.stop()