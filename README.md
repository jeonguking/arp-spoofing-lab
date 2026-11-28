# C로 구현한 ARP 스푸핑 실습

본인 소유의 Windows 노트북, Ubuntu 가상 머신, iPhone 핫스팟으로 구성한 네트워크에서 ARP Reply를 직접 만들고 결과를 관찰한 기록이다. Ubuntu는 게이트웨이 IP를 자신의 MAC 주소와 연결한 Reply를 Windows에 보낸다. 이후 Windows의 ARP 캐시와 패킷 경로를 확인한다.

![ARP 스푸핑 시연: Ubuntu tcpdump와 Windows ARP 캐시](assets/demo.gif)

> GIF는 2026-11-25 화면 녹화의 16초 이후 구간을 잘라 2배속, 5fps로 변환했다. 화면에서 실습과 무관한 브라우저·대화 영역은 제외했다. 원본 녹화의 오디오는 GIF에 포함되지 않는다.

## 실습 구성

| 역할 | 장치 | 실습 당시 주소 |
| --- | --- | --- |
| 게이트웨이 | iPhone 핫스팟 | `172.20.10.1` / `d6:ff:1a:1c:d0:64` |
| 대상 | Windows 노트북 내장 Wi-Fi | `172.20.10.3` / `e0:c9:32:66:46:4e` |
| ARP 응답 송신 및 중계 | Ubuntu VM의 Archer T2U USB Wi-Fi | `172.20.10.4` / `b8:fb:b3:da:39:dc` |

정상 상태에서 Windows의 `172.20.10.1` 항목은 iPhone의 MAC을 가리킨다. 이 실습은 Windows가 게이트웨이를 찾는 ARP Request를 보낼 때, Ubuntu가 다음의 위조된 대응 관계를 응답한다.

```text
172.20.10.1 (게이트웨이 IP) → b8:fb:b3:da:39:dc (Ubuntu MAC)
```

그 결과 Windows가 게이트웨이로 보내려는 프레임의 목적지 MAC을 Ubuntu의 MAC으로 선택할 수 있다. **ARP 캐시 변경과 실제 패킷 중계는 별개**다. 중계에는 Ubuntu의 IP 포워딩과 SNAT가 추가로 필요하다.

## C 코드의 흐름

전체 소스: [`src/arp_gateway_lab.c`](src/arp_gateway_lab.c)

1. `socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP))`으로 Ethernet 헤더를 포함해 다루는 ARP 패킷 소켓을 연다.
2. `if_nametoindex()`와 `ioctl()`로 지정한 인터페이스의 번호, IPv4 주소, MAC 주소를 확인하고 `bind()`로 수신 인터페이스를 제한한다.
3. 최대 20초 동안 `poll()`·`recv()`로 ARP Request를 기다린다. 대상 Windows의 IP/MAC에서 게이트웨이 IP를 묻는 요청만 처리한다.
4. 42바이트 Ethernet + ARP Reply를 만든다. `arp_spa`에는 **게이트웨이 IP**, `arp_sha`에는 **Ubuntu MAC**을 넣는다.
5. `sendto()`로 해당 Windows MAC에 Reply 12개를 0.4초 간격으로 보내고 종료한다. 일치하는 Request가 없으면 전송하지 않는다.

이 코드는 실습 당시 주소가 소스에 고정돼 있다. **다른 실습망에서 실행하기 전** `VICTIM_IP`, `GATEWAY_IP`, `ATTACKER_IP`, `victim_mac`을 자신이 관리하는 기기의 값으로 수정해야 한다.

## 빌드 및 확인

Ubuntu에서 인터페이스와 주소를 먼저 확인한다.

```bash
ip -br addr
ip route
ip link show <Ubuntu-Wi-Fi-인터페이스>
gcc -std=c11 -O2 -Wall -Wextra -o arp_gateway_lab src/arp_gateway_lab.c
```

서로 다른 Ubuntu 터미널에서 패킷 캡처와 프로그램을 실행한다. 아래 인터페이스 이름은 당시 실습 환경의 값이다.

```bash
sudo tcpdump -i wlxb8fbb3da39dc -nne 'arp or (icmp and host 1.1.1.1)'
```

```bash
sudo ./arp_gateway_lab wlxb8fbb3da39dc
```

Windows 관리자 명령 프롬프트에서 ARP 캐시를 비우고 게이트웨이에 통신을 시도하면 Request를 유도할 수 있다.

```bat
arp -d 172.20.10.1
ping -n 1 172.20.10.1
arp -a 172.20.10.1
```

녹화에는 Windows의 `arp -a` 출력에서 게이트웨이 IP가 Ubuntu MAC으로 바뀐 장면과, 캐시를 비운 뒤 다시 실제 게이트웨이 MAC으로 돌아온 장면이 담겨 있다.

## 관찰한 결과

블로그 글에 기록된 캡처에서는 Windows의 Request 직후 다음 Reply가 보인다.

```text
ARP Request: who-has 172.20.10.1 tell 172.20.10.3
ARP Reply:   172.20.10.1 is-at b8:fb:b3:da:39:dc
```

이후 Windows가 게이트웨이의 도달 가능성을 확인하는 ARP Request를 Ubuntu MAC으로 보낸다. 이는 위조된 대응 관계를 일시적으로 사용한 근거다.

IP 포워딩 및 SNAT가 활성화된 상태의 ICMP 캡처는 다음과 같다. 원문의 `seq 85` 패킷을 단계별로 옮겼다.

| 구간 | IP 패킷 | 확인할 점 |
| --- | --- | --- |
| Windows → Ubuntu | `172.20.10.3 → 1.1.1.1` | Ethernet 목적지 MAC이 Ubuntu |
| Ubuntu → iPhone | `172.20.10.4 → 1.1.1.1` | SNAT로 출발지 IP가 Ubuntu로 변경 |
| iPhone → Ubuntu | `1.1.1.1 → 172.20.10.4` | 응답이 Ubuntu로 돌아옴 |
| Ubuntu → Windows | `1.1.1.1 → 172.20.10.3` | 역방향 변환 후 Windows로 전달 |

`arp_gateway_lab.c`는 **ARP Reply만 송신**한다. IP 포워딩과 SNAT 규칙은 이 프로그램에 포함되지 않는다. 원문에는 실습 당시 `net.ipv4.ip_forward=1`과 위의 SNAT 결과가 기록돼 있지만, 실제 사용한 NAT 규칙 명령은 기록돼 있지 않다.

## 실습 종료

프로그램은 12회 전송 후 자동 종료된다. 중간에 멈추려면 `Ctrl+C`를 누른다. Windows 관리자 명령 프롬프트에서 게이트웨이 ARP 항목을 지운 뒤 실제 MAC으로 다시 학습됐는지 확인한다.

```bat
arp -d 172.20.10.1
ping -n 1 172.20.10.1
arp -a 172.20.10.1
```

실습을 위해 별도로 변경한 IP 포워딩·NAT 설정도 원래 상태로 되돌린다.

## 참고

- [원문: ARP 스푸핑 구현](https://jeonguk04.tistory.com/43) — 비밀번호 보호 글. 이 저장소에는 비밀번호를 포함하지 않는다.
- [RFC 826: Address Resolution Protocol](https://www.rfc-editor.org/rfc/rfc826)
- [Linux `packet(7)`](https://man7.org/linux/man-pages/man7/packet.7.html)
- [Linux kernel IP sysctl: `ip_forward`](https://www.kernel.org/doc/html/latest/networking/ip-sysctl.html)

