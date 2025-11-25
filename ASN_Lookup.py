import socket
import cymruwhois
import os


ip_range_0 = []
ip_range_1 = []
ip_range_2 = []
ip_range_3 = []
ip_range_4 = []
ip_range_5 = []
ip_range_6 = []
ip_range_7 = []
ip_range_8 = []
ip_range_9 = []
ip_range_10 = []
ip_range_11 = []
ip_range_12 = []
ip_range_13 = []
ip_range_14 = []
ip_range_15 = []
ip_range_16 = []
ip_range_17 = []
ip_range_18 = []
ip_range_19 = []
ip_range_20 = []
ip_range_21 = []
ip_range_22 = []
ip_range_23 = []
ip_range_24 = []



def main():
    filename = 'doms.txt'
    try:
       if os.path.isfile(filename) == True:
          with open(filename, 'r') as f:
               domains = f.read().split()
               print(f'Uploaded: {len(domains)} (sub)domains')
               for domain in domains:
                   ip = socket.gethostbyname(domain)
                   c = cymruwhois.Client()
                   r = c.lookup(ip)
                   print(f'\n[+] Domain: {domain} | Country: {r.cc} | ASN: {r.asn} | AS Name: {r.owner} | IP: {r.ip} | IP Range: {r.prefix}')
                   for i in  range(0, 25):
                       if r.prefix.endswith(f'/{i}'):
                          ip_range_name = f'ip_range_{i}'
                          ip_range = globals()[ip_range_name]
                          ip_range.append(r.ip)
                          if ip_range != None:
                             print(f'IP range /{i} total IPs {len(ip_range)}')
                          else:
                              pass
                       else:
                           pass
       else:
           print('Error: File not found..')
    except:
        pass



if __name__ == "__main__":
   main()
