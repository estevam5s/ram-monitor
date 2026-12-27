# Monitor de RAM

Mostra em tempo real a memória da VPS, por contêiner e por processo, em https://ram.estevamsouza.com.br (com senha, no Traefik).

- `app.py`: servidor em Python puro. Lê os cgroups e os processos do servidor, esconde senhas que apareçam em linhas de comando e guarda o histórico em `/opt/ram-monitor/dados`.
- `index.html`: o painel.
- `publico/`: documentos legais, robots, sitemap e a página 404, abertos sem senha.

Publicar: `./deploy.sh`. A versão anterior fica em `/opt/ram-monitor/anterior`.
