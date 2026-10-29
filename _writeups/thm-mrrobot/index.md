---
title: "THM — Mr. Robot"
permalink: /writeups/thm-mrrobot/
date: 2026-10-29
platform: "TryHackMe"
difficulty: "low"
tags: ["Linux", "WordPress", "Brute Force", "Privilege Escalation"]
description: "Enumeração de WordPress, acesso inicial via painel administrativo e escalação de privilégios até root com Nmap SUID."
---

# TryHackMe: Mr. Robot — do WordPress ao root

Este write-up registra o percurso completo do laboratório **Mr. Robot** da plataforma TryHackMe.

> O IP muda entre sessões: defina `TARGET` com o endereço mostrado pelo TryHackMe.

## 1. Reconhecimento e descoberta do WordPress

Como todo bom CTF comecei com o PORTSCAN de cada dia, depois de identificadas as portas abertas fiz uma verificação de versões:

```bash
export TARGET=10.64.149.52
nmap -Pn -n -sT -p- -T3 "$TARGET"
nmap -Pn -n -sT -sV -p 22,80,443 --reason -T3 "$TARGET"
```

```bash
PORT    STATE SERVICE  REASON  VERSION
22/tcp  open  ssh      syn-ack OpenSSH 8.2p1 Ubuntu 4ubuntu0.13 (Ubuntu Linux; protocol 2.0)
80/tcp  open  http     syn-ack Apache httpd
443/tcp open  ssl/http syn-ack Apache httpd
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel
```

O primeiro scan encontrou `22/tcp`, `80/tcp` e `443/tcp` abertas; 
A detecção de versão identificou OpenSSH `8.2p1 Ubuntu 4ubuntu0.13`, Apache em HTTP e HTTPS que responderam `200 OK` com headers semelhantes. No source code da webpage, encontrei referências a `/wp-content/themes/twentyfifteen/` e a possíveis versões `ver=4.3.1` o que aponta para o CMS WordPress.

Dando seguimento a análise `robots.txt` forneceu a pista que deu o start real no pentest:

```bash
curl -sS -i --max-time 20 "http://$TARGET/robots.txt"
```
![robots](images/1.png)

Aqui fiz o download de `fsocity.dic` e seu conteudo claramente é uma wordlist e obtive a primeira KEY: `key-1-of-3.txt`. 

**KEY:**
![key1](images/2.png)

**WORDLIST:**
![wordlist](images/3.png)


```bash
curl -sS -i --max-time 20 "http://$TARGET/key-1-of-3.txt"
```

```bash
curl -sS --fail "http://$TARGET/fsocity.dic" -o fsocity.dic
wc -l fsocity.dic
LC_ALL=C sort -u fsocity.dic | wc -l
```

Resultado: 858.160 linhas no arquivo original e 11.451 entradas ao deduplicar.<br>
Ao conseguir uma wordlist em CTFs tenho o hábito de criar uma versão invertida e rodar as duas em paralelo em bruteforces (muitas vezes a senha tá próximo do fim da wordlist.):

```bash
awk '!seen[$0]++' fsocity.dic > fsocity.unique.dic
tac fsocity.unique.dic > fsocity.unique.rev.dic
```


## 2. Enumerar o usuário e obter acesso administrativo

Como as análises iniciais apontaram para Wordpress, tentei acesso a página de login: `/wp-login.php`, SUCESSO.<br>
Vamos lá, estamos em um CTF chamado MRROBOT e com uma wordlist e uma login page na mão, isso aqui não é o mundo real e não precisamos reinventar a roda, o básico é mais do que suficiente aqui.<br>
Você não achou que eu ia mandar um bruteforce sem antes testar o ÓBVIO né?<br>
Depois de deduplicar a wordlist as primeiras linhas já apresentaram ótimos candidatos pra um usuário, o que eu precisava entender nesse ponto é se a tela de login permitia a enumeração de usuários.<br>
Como a gente faz isso?<br> 
Simples meu amigo, coloca um usuário e senha que você sabe que não existe e observa o retorno.<br>
Nesse caso o retorno foi "ERROR: Invalid username"<br>
![WordpressUserEnumeration](images/4.png)

Indício ótimo, se a plataforma "contou" que o usuário é inválido, ela provavelmente vai "contar" quando ele for válido.<br> 
Lembra que eu te falei dos bons candidatos a usuário válido na wordlist depois de deduplicada?<br> 
Pois é, a segunda ocorrência era Elliot e adivinha, ao colocar esse user com uma senha aleatória o retorno foi: `ERROR: The password you entered for the username Elliot is incorrect.`. BINGO.<br>
![WordpressUserEnumeration](images/5.png)

E a senha?<br> 
Bom, novamente reforço, isso aqui é um CTF, e estamos com uma wordlist na mão. Não preciso dizer mais nada né?<br>
Eu ia usar o BurpSuite pra fazer o bruteforce usando o repeater, mas tenho só a versão community o que torna esse processo extremamente lento.<br>
Então e meu "assistente" criamos um script pra realizar o bruteforce `wp-spray.py`.<br>
Confesso que ele exagerou bastante, se fosse pra fazer na mão eu teria feito algo muito mais simples e menos rebuscado. Mas meu assistente tem tempo, eu que não tenho.<br>
E se você estiver se perguntando quem é meu assistente, SIM AMIGOS eu uso IA pra hacking, ou você acha que eu ia ficar preso no saudosismo de fazer tudo manualmente só porquê eu quero dizer que sou fodão?<br>
A realidade não é mais a mesma e se adaptar é exatamente um dos pontos principais do mindset hacker.<br>
Continuando...<br>
Rodei a bazuca do script do meu assistente na wordlist normal e na invertida e como eu disse anteriormente, a invertida deu resultado primeiro.<br>

```bash
python3 -u wp-spray.py \
  --target "http://$TARGET" \
  --user Elliot \
  --wordlist fsocity.unique.rev.dic \
  --delay 0.03
```

`-u` faz o Python descarregar stdout sem buffering, para que mensagens de progresso apareçam imediatamente.

![WPLoginBruteForce](images/6.png)

OBSERVAÇÃO: EU SEI QUE PODERIA TER USADO O HYDRA PRA MESMA COISA. EU SEI... SAI DAQUI.

## 3. Do painel WordPress a um shell como `daemon`

Fiz o login e já caí como Administrador. Well well, lerygo...
![WordpressUserPrivileges](images/7.png)

Aqui confesso que sem meu assistente eu demoraria um pouco mais já que eu não tinha até o momento experiência com esse cenário. Mas sinceramente, não requer prática nem tampouco habilidade, trocando uma ideia com ele notei dois caminhos mais prováveis, plugins e theme editor (que até o momento eu não sabia como funcionava.).<br>
Quando entrei no editor de tema... Rapaz, dá pra editar as páginas em php??? GG.<br> 
Peguei uma revshell no kali mesmo em `/usr/share/webshells/php/php-reverse-shell.php`, alterei IP e PORTA conforme necessidade.<br>
![WordpressThemeEditor](images/8.png)

Subi a escuta com `nc -lnvp <PORTA>`, acessei uma path inexistente `http://$TARGET/naoexiste` pra chamar a 404.php e fazer o server interpretar a revshell.<br> 
Voilla, tamo dentro. Quem somos? `daemon`.<br>
![RevShellAccess](images/9.png)

## 4. De `daemon` a `robot`

Depois da revshell delicinha, fui pro basicão, listar conteúdo da home > diretório de usuário `/home/robot` > dentro dele `password.raw-md5` e `key-2-of-3.txt`. <br>
O arquivo `password.raw-md5`, apesar de pertencer a `robot`, era legível pelo user `daemon` e continha uma hash MD5 que muito provavelmente é a senha de acesso ao serviço ssh que identifiquei na enumeração de portas.<br>
![robotpasshash](images/10.png)

A hash foi consultada em um serviço público de identificação de hashes e retornou a senha correspondente.<br>
Cê achou que eu ia perder meu tempo com um bruteforce?? Errou de novo.<br>
Depois fui conferir a senha não tava na wordlist `fsocity.dic`. Então ou eu acertei o que o criador do CTF esperava que fosse feita a consulta da hash online, ou essa senha tava em algum outro arquivo no servidor, ou ele esperava um bruteforce com uma wordlist padrão tipo a rockyou.<br>
Com a senha e o usuário em mão, como esperado consegui acesso via SSH e peguei a segunda KEY.<br>
Agora o papo é virar o dono da máquina.<br>
![robotsshaccess](images/11.png) 

## 5. De `robot` a root

Como `robot` não tinha permissões úteis de `sudo`, enumerei arquivos SUID ativo e com o user root como owner. E aqui vai um conhecimento bacana pra você que não faz ideia do que é que eu tô falando:<br>
`SUID (Set User ID)` é um bit de permissão especial no Linux/Unix. Quando ele está ativo em um binário executável, ao rodar esse binário, o EUID (effective user ID) do processo não é o seu usuário, mas o dono do arquivo.<br>
Logo pra se eu encontro um binário que o dono seja o user `root` com o SUID ativo e permissão de execução para qualquer usuário, eu posso tentar usá-lo para por meio do perfil de permissão do binário, escalar o privilégio na máquina.<br>
Mas pra isso o binário tem que oferecer caminho pra transformar o EUID em execução arbitrária.<br>
Continuando...

```bash
find / -perm -4000 -type f 2>/dev/null
```
![robotsshaccess](images/12.png)


Entre binários comuns do sistema, `/usr/local/bin/nmap` chamou atenção. A versão observada era `3.81`; esse binário ainda incluía o modo interativo antigo. Como estava configurado com SUID, iniciar um shell por esse modo manteve os privilégios efetivos elevados.

```text
$ /usr/local/bin/nmap --version
... Nmap version 3.81 ...
nmap> !sh
root@ip-10-65-186-146:~# id
uid=0(root) gid=0(root) groups=0(root),1002(robot)
```
![robotsshaccessroot](images/13.png)

Aqui foi só partir pro abraço e ler a key em `/root`

![key3](images/13.png)

## Cadeia resumida

```text
robots.txt
→ wordlist fsocity.dic + endpoint da primeira key
→ deduplicação e inversão da wordlist
→ enumeração do usuário pelo comportamento do wp-login.php
→ senha válida para a conta WordPress Elliot
→ role Administrator
→ edição do template 404.php e execução PHP
→ shell como daemon
→ arquivo de hash MD5 legível em /home/robot
→ credencial validada via SSH como robot
→ Nmap 3.81 com SUID e modo interativo
→ root e leitura da key final
```

## O que ficou demonstrado

- `robots.txt` expunha a wordlist e a localização da primeira key.
- A resposta de `wp-login.php` permitia distinguir usuário válido de usuário inexistente.
- O teste direcionado encontrou credencial de WordPress; a role Administrator foi confirmada no painel.
- A edição do template PHP permitiu execução remota e um shell inicial como `daemon`.
- Um arquivo de hash acessível a `daemon` levou a uma credencial validada para `robot` via SSH.
- Um Nmap `3.81` com SUID e modo interativo permitiu obter root e concluir o acesso às keys.
