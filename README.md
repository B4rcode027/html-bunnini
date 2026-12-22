# Bunnini Store · Flask, Neon e Vercel

A vitrine usa o catálogo da versão revisada, com os pedidos por Instagram e WhatsApp. O cadastro e o login de clientes usam PostgreSQL. A sacola continua no navegador. A recuperação de senha por e-mail e a verificação de endereço de e-mail precisam de uma integração de envio.

## Prepare o banco na Neon

1. No projeto Neon, abra o **SQL Editor** e selecione a branch e o banco que a loja vai usar.
2. Cole todo o conteúdo de `schema.sql` e clique em **Run**. O script pode ser executado novamente sem apagar contas.
3. Em **Connect**, selecione o mesmo banco e copie a URL com **Connection pooling** ativado. Mantenha os parâmetros TLS fornecidos pela Neon. Essa URL do PostgreSQL é o valor de `DATABASE_URL`.

## Publique pela Vercel

1. Extraia o ZIP e envie a pasta do projeto a um repositório no GitHub. O arquivo `app.py` precisa estar na raiz selecionada na Vercel.
2. Importe o repositório na Vercel. O projeto está configurado com o preset **Flask**.
3. Nas variáveis de ambiente do projeto, adicione `DATABASE_URL` com a URL da Neon e `SECRET_KEY` com uma chave aleatória. Você pode gerar a chave no terminal do Windows com o comando abaixo. Configure as variáveis para **Production** antes do deploy. Se também usar **Preview**, configure um banco de teste e uma chave próprios nesse ambiente e execute o SQL nesse banco.
4. Faça o deploy. Na página da loja, abra **Entrar → Registrar** e crie uma conta de teste. O cadastro inicia a sessão automaticamente. Use **Minha conta → Sair da conta** e entre novamente.

```powershell
py -c "import secrets; print(secrets.token_hex(32))"
```

Se a integração do Marketplace já tiver criado `DATABASE_URL`, confira se ela aponta para o mesmo banco em que executou o SQL. As credenciais ficam nas variáveis do servidor. Mantenha o arquivo `.env` fora do GitHub.

## Rode localmente no Windows

Com Python 3.12 instalado, abra a pasta extraída no VS Code e execute no PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
```

Preencha os dois valores no `.env`. Aponte de preferência para um banco de teste da Neon com o SQL já aplicado. Depois execute:

```powershell
.\.venv\Scripts\python.exe -m flask --app app check-db
.\.venv\Scripts\python.exe -m flask --app app run
```

Abra http://127.0.0.1:5000/ no navegador. No Git Bash, use `./.venv/Scripts/python.exe` como executável e `cp .env.example .env` para criar o arquivo na primeira configuração.

## Estrutura

- `app.py` serve a loja e a API de contas.
- `templates/index.html` contém a vitrine.
- `public/style.css`, `public/account.js` e `public/assets/` contêm os arquivos públicos.
- `schema.sql` cria as tabelas de contas e de limite de tentativas.
- `vercel.json` define o preset de deploy.

A senha é armazenada como hash scrypt. A sessão usa cookie assinado e HttpOnly, com Secure no deploy da Vercel. O cadastro exige de 12 a 128 caracteres na senha.
