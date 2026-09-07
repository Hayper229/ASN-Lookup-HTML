import socket
import cymruwhois
import os
import time
import pycountry
import requests
import loguru
import user_agent

def get_country_name(country_code):
    try:
        return pycountry.countries.get(alpha_2=country_code).name
    except LookupError:
        return country_code

def get_server_banner(ip):
    log = loguru.logger
    headers = {'User-Agent': user_agent.generate_user_agent()}
    try:
        response = requests.get(f'http://{ip}', headers=headers, timeout=5)
        return response.headers.get('Server', 'Unknown')
    except requests.RequestException:
        try:
            response = requests.get(f'https://{ip}', headers=headers, timeout=5)
            return response.headers.get('Server', 'Unknown')
        except requests.RequestException:
            return 'Unknown'

def main():
    log = loguru.logger
    main_html_1 = f'<!DOCTYPE html>\n<html lang="ru">\n<head>\n<meta charset="UTF-8">\n<meta name="viewport" content="width=device-width, initial-scale=1.0">\n<title>Report</title>\n</head>\n<body>\n<h1>Host DUMPED</h1>\n<p>Generated on: <span id="date">{time.asctime()}</span></p>\n<div class="section">\n<h1 style="text-align: center; font-size: 24px;">Top {{0}} Banners</h1>\n<table>\n<tr><th>Name</th><th>Count</th></tr>'
    asn_html = '<h2 style="text-align: center; font-size: 24px;">Top {0} ASN</h2><table><tr><th>ASN</th><th>ASN Name</th><th>Network Range</th><th>Count</th></tr>'
    country_html = '<h2 style="text-align: center; font-size: 24px;">Top {0} Countries</h2><table><tr><th>Name</th><th>Count</th></tr>'
    filename = 'doms.txt'
    results = {}
    asn_s = {}
    country_count = {}
    banner_count = {}
    main_html_2 = ""
    
    try:
        if os.path.isfile(filename):
            with open(filename, 'r') as f:
                domains = f.read().split()
                log.success(f'Uploaded: {len(domains)} (sub)domains')
                
                for domain in domains:
                    domain = domain.strip()
                    if not domain:
                        continue
                        
                    # Защита от DNS-ошибок (несуществующие домены)
                    try:
                        ip = socket.gethostbyname(domain)
                    except (socket.gaierror, socket.timeout):
                        log.error(f'[-] Domain: {domain} | Error: Cannot resolve IP')
                        continue
                    except Exception:
                        continue

                    # Защита от сбоев WHOIS
                    try:
                        c = cymruwhois.Client()
                        r = c.lookup(ip)
                    except Exception:
                        continue

                    # Вывод в лог в оригинальном формате
                    banner = get_server_banner(ip)
                    log.info(f'\n[+] Domain: {domain} | ASN Name: {r.owner} | IP: {r.ip} | Network Range: {r.prefix} | Server banner: {banner}')
                    
                    asn_s[r.asn] = (r.owner, r.prefix)
                    if r.owner not in results:
                        results[r.owner] = 0
                    results[r.owner] += 1
                    
                    # Защита от ошибок парсинга кода страны
                    try:
                        country_code = r.owner.split()[-1]
                        full_country_name = get_country_name(country_code)
                    except Exception:
                        full_country_name = "Unknown"
                        
                    if full_country_name not in country_count:
                        country_count[full_country_name] = 0
                    country_count[full_country_name] += 1
                    
                    if banner not in banner_count:
                        banner_count[banner] = 0
                    banner_count[banner] += 1
            
            # --- Оригинальный блок генерации HTML-файла ---
            banner_count_html = ''
            for banner, count in banner_count.items():
                banner_count_html += f'<tr><td>{banner}</td><td>{count}</td></tr>'
            main_html_1 = main_html_1.format(len(banner_count)) + banner_count_html + '</table>'
            
            asn_count = len(results)
            asn_html = asn_html.format(asn_count)
            for asn_num, (asn_name, network_range) in asn_s.items():
                count = results[asn_name]
                main_html_2 += f'<tr><td>{asn_num}</td><td>{asn_name}</td><td>{network_range}</td><td>{count}</td></tr>'
            
            country_count_html = ''
            for country, count in country_count.items():
                country_count_html += f'<tr><td>{country}</td><td>{count}</td></tr>'
            country_html = country_html.format(len(country_count)) + country_count_html + '</table>'
            
            center_html = '''<style>\nbody {background-color: black;\n color: #00ff00; font-family: "Courier New", monospace; margin: 5px;}\nh1 {text-align: center; font-weight: bold;}\ntable {width: 100%; border-collapse: collapse; margin: 20px 0;}\nth, td {border: 1px solid #00ff00; padding: 8px; text-align: center;}\nth {font-weight: bold;}\n.section {margin-bottom: 30px;}</style>'''
            main_html = main_html_1 + asn_html + main_html_2 + '''</table></div>''' + country_html + center_html + '''</body></html>'''
            
            with open('dump_index.html', 'w') as f:
                f.write(main_html)
        else:
            log.error('File not found..')
    except Exception as e:
        log.error(f'{e}')
    except KeyboardInterrupt:
           pass
if __name__ == "__main__":
    main()
