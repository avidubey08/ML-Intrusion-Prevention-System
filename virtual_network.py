from mininet.net import Mininet
from mininet.node import Controller, OVSKernelSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel

def build_smart_home_network():
    # 1. Initialize the main network environment
    smart_home_net = Mininet(controller=Controller, switch=OVSKernelSwitch)
    
    # 2. Add the network brain (Controller)
    smart_home_net.addController('c0')
    
    # 3. Add the central home router (Switch)
    home_router = smart_home_net.addSwitch('s1')
    
    # 4. Add the Devices with explicit static IPs
    smart_tv = smart_home_net.addHost('h1', ip='10.0.0.1')
    smart_bulb = smart_home_net.addHost('h2', ip='10.0.0.2')
    hacker_machine = smart_home_net.addHost('h3', ip='10.0.0.66')
    
    # 5. Plug the ethernet cables from the devices into the router
    smart_home_net.addLink(smart_tv, home_router)
    smart_home_net.addLink(smart_bulb, home_router)
    smart_home_net.addLink(hacker_machine, home_router)
    
    # 6. Boot up the network
    print("Starting Smart Home Network...")
    smart_home_net.start()
    
    # 7. Open the command line interface so we can run our attacks
    CLI(smart_home_net)
    
    # 8. Shut down gracefully when we exit the CLI
    smart_home_net.stop()

if __name__ == '__main__':
    # Set the logging level to 'info' so we can see the network boot sequence
    setLogLevel('info')
    build_smart_home_network()