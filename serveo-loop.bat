:loop
ssh -i %USERPROFILE%\.ssh\id_rsa_serveo -o ServerAliveInterval=60 -R myzlm:80:localhost:3001 serveo.net
timeout /t 5
goto loop