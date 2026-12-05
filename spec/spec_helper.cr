require "spec"
require "../src/server"
require "../src/client"

def kernel_ipv6? : Bool
  UDPSocket.new(Socket::Family::INET6).close
  true
rescue Socket::Error
  false
end
