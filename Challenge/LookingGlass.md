# Reconnaissance

First, Lets scan the <TARGET_IP> with rustscan.

```bash
rustscan -a <TARGET_IP>
```
The output showing a lot of ports with unknown service

![alt text](images/image.png)

Because we haven't set the -sV option for rustscan to detect the service. Also, In this context which contain a lot of service and its may be duplicate (5000 ports from 9000 to 13999).

Scanning again with some filter and options

```bash
rustscan -a <TARGET_IP> -- -sV | awk '$2=="open" && !/unknown/ { line=$0; $1=""; if (!seen[$0]++) print line }'
```

The script above does what I telling above

* detecting service
* filtering out the unknown "service".
* Only print the output for different service name.

The Result is below:

![alt text](images/image-1.png)

This IP have 3 dividual services. Two of them for SSH, and jetdirect? which is the service for some IoT Devices with raw TCP protocol.

# Exploit

Let start with port 9100.
![alt text](images/image-2.png)

When I use the basic ssh login on port 9100. It telling me that this service require ssh-rsa for HostKeyAlgorithm Encryption. so we need to modify the ssh command to use that Algorithm.

```bash
ssh -oHostKeyAlgorithms=+ssh-rsa -p 9100 root@10.49.178.24
```
![alt text](images/image-3.png)

SSH Successful, but the connection close immediately after printing **Lower**. which mean I try port to low, for the real services.

But we have 5000 ports to search for only one entry. I suggest using Binary Search for searching the response.

```python
import socket, subprocess

host = "10.49.178.24"
low, high = 9000, 13999

def is_open(port):
    with socket.socket() as s:
        s.settimeout(0.2)
        return s.connect_ex((host, port)) == 0

while low <= high:
    mid = (low + high) // 2
    probe, step = mid, 1
    while not is_open(probe):
        probe = mid + step if mid + step <= high else mid - step
        if probe < low:
            low = high + 1
            break
        step += 1
    if low > high:
        break

    res = subprocess.run(
        ["ssh", "-T", "-n", "-oHostKeyAlgorithms=+ssh-rsa",
         "-oStrictHostKeyChecking=no", "-oUserKnownHostsFile=/dev/null",
         "-oLogLevel=ERROR", "-oBatchMode=yes", "-oPubkeyAuthentication=no",
         "-p", str(probe), f"root@{host}"],
        capture_output=True, text=True
    )
    out = res.stdout.strip()
    print(f"Port {probe} -> {out}")

    if out == "Lower":
        low = probe + 1
    elif out == "Higher":
        high = probe - 1
    elif out:
        print(f"\nTrue port: {probe}\n{out}")
        break
```

Hers is the result, we found the real port on port 13996
![alt text](images/image-4.png)

The context in the port is the poem with the secret input for credentials
```text

You've found the real service.
Solve the challenge to get access to the box
Jabberwocky
'Mdes mgplmmz, cvs alv lsmtsn aowil
Fqs ncix hrd rxtbmi bp bwl arul;
Elw bpmtc pgzt alv uvvordcet,
Egf bwl qffl vaewz ovxztiql.

'Fvphve ewl Jbfugzlvgb, ff woy!
Ioe kepu bwhx sbai, tst jlbal vppa grmjl!
Bplhrf xag Rjinlu imro, pud tlnp
Bwl jintmofh Iaohxtachxta!'

Oi tzdr hjw oqzehp jpvvd tc oaoh:
Eqvv amdx ale xpuxpqx hwt oi jhbkhe--
Hv rfwmgl wl fp moi Tfbaun xkgm,
Puh jmvsd lloimi bp bwvyxaa.

Eno pz io yyhqho xyhbkhe wl sushf,
Bwl Nruiirhdjk, xmmj mnlw fy mpaxt,
Jani pjqumpzgn xhcdbgi xag bjskvr dsoo,
Pud cykdttk ej ba gaxt!

Vnf, xpq! Wcl, xnh! Hrd ewyovka cvs alihbkh
Ewl vpvict qseux dine huidoxt-achgb!
Al peqi pt eitf, ick azmo mtd wlae
Lx ymca krebqpsxug cevm.

'Ick lrla xhzj zlbmg vpt Qesulvwzrr?
Cpqx vw bf eifz, qy mthmjwa dwn!
V jitinofh kaz! Gtntdvl! Ttspaj!'
Wl ciskvttk me apw jzn.

'Awbw utqasmx, tuh tst zljxaa bdcij
Wph gjgl aoh zkuqsi zg ale hpie;
Bpe oqbzc nxyi tst iosszqdtz,
Eew ale xdte semja dbxxkhfe.
Jdbr tivtmi pw sxderpIoeKeudmgdstd
Enter Secret:	Incorrect secret.

```

I know that this poem is Encoded with Vigenère cipher And the KEY after compare with the original poem is THEALPHABETCIPHER

and the Secret to Enter is: bewareTheJabberwock

After enter that Secret you will get the Credentials to ssh into the server:

![alt text](image-5.png)

jabberwock:BorderReachAttentionVentured

And you can get the first flag *remember to reverse it back before submit*:

thm{65d3710e9d75d5f346d2bac669119a23}

