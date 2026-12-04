# Analisador de Logs de Autenticação

Script em Python que lê logs de autenticação em CSV e gera um relatório de triagem: total de eventos, falhas por IP e possíveis tentativas de **força bruta**.

> **Projeto de estudo.** Dados 100% sintéticos (IPs das faixas reservadas para documentação — TEST-NET). Não é uma ferramenta de produção nem experiência profissional em SOC.

## O problema

Em uma operação de SOC Tier 1, uma das tarefas mais comuns é triar alertas de autenticação: muitas falhas de login vindas do mesmo IP, em pouco tempo, podem indicar uma tentativa de força bruta. Fazer essa triagem na mão, log por log, é lento e sujeito a erro.

Este script automatiza a primeira parte dessa triagem.

## Como funciona

1. Lê um CSV com eventos de autenticação (`timestamp,ip,usuario,resultado`).
2. Conta as falhas de login por IP.
3. Detecta rajadas: IPs com 5 ou mais falhas dentro de uma janela de 10 minutos (valores ajustáveis).
4. Gera um relatório em texto com ranking de falhas, IPs suspeitos e ação sugerida.

## Como executar

Pré-requisito: Python 3.8 ou superior. Nenhuma dependência externa.

```bash
# Análise do arquivo de exemplo
python analisador_logs.py logs_exemplo.csv

# Com limite e janela personalizados (ex.: 10 falhas em 15 minutos)
python analisador_logs.py logs.csv --limite 10 --janela 15

# Salvando o relatório em arquivo
python analisador_logs.py logs_exemplo.csv --saida relatorio.txt
```

## Exemplo de saída

```
RELATÓRIO DE TRIAGEM — LOGS DE AUTENTICAÇÃO
================================================
Total de eventos: 40
Logins com sucesso: 24
Falhas de login: 16

FALHAS POR IP (ordem decrescente)
------------------------------------------------
203.0.113.45: 13 falha(s)
198.51.100.23: 1 falha(s)

POSSÍVEIS TENTATIVAS DE FORÇA BRUTA (limite: 5 falhas em 10 min)
------------------------------------------------
IP suspeito: 203.0.113.45
  Total de falhas: 13
  Maior rajada em 10 min: 13 falha(s)
  Primeira falha: 2026-12-01 09:02:11 | Última falha: 2026-12-01 09:09:18
  Ação sugerida: investigar o IP e avaliar bloqueio temporário; verificar se houve login com sucesso após as falhas.
```

O arquivo [`relatorio_exemplo.txt`](relatorio_exemplo.txt) é a saída completa da análise do [`logs_exemplo.csv`](logs_exemplo.csv).

## Mapeamento MITRE ATT&CK

| Técnica | ID | Descrição |
| --- | --- | --- |
| Brute Force | [T1110](https://attack.mitre.org/techniques/T1110/) | Tentativas repetidas de autenticação para adivinhar credenciais |

## O que aprendi

- Leitura e tratamento de arquivos CSV com Python (`csv`, `datetime`).
- Detecção de rajadas com janela deslizante (*sliding window*).
- Como estruturar uma triagem: separar o que é ruído (1 ou 2 falhas isoladas, como erro de digitação) do que é sinal (13 falhas do mesmo IP em 7 minutos).
- Que um relatório de triagem não decide sozinho: ele aponta o suspeito, mas escalar ou encerrar o caso depende de contexto (o IP é conhecido? houve login com sucesso depois?).

## Próximos passos

- [ ] Aceitar outros formatos de log (ex.: syslog).
- [ ] Exportar o relatório em JSON, além de texto.
- [ ] Adicionar detecção de *password spraying* (muitos usuários, poucas tentativas por usuário, mesmo IP).

## Sobre mim

Valter Dias — Técnico de Informática N1/N2 em transição para SOC / Blue Team. Cursando o Certificado de Cibersegurança do Google (Coursera).

- GitHub: https://github.com/D-vart
- LinkedIn: https://www.linkedin.com/in/valterantoniodiasjunior
