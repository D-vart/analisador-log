#!/usr/bin/env python3
"""Analisador de logs de autenticação — projeto de estudo (SOC Tier 1).

Lê um arquivo CSV com eventos de autenticação e gera um relatório de
triagem: total de eventos, falhas por IP e possíveis tentativas de
força bruta (muitas falhas do mesmo IP em um curto intervalo).

Formato esperado do CSV (cabeçalho obrigatório):
    timestamp,ip,usuario,resultado
    2026-12-01 09:02:11,203.0.113.45,admin,falha

Uso:
    python analisador_logs.py logs_exemplo.csv
    python analisador_logs.py logs.csv --limite 5 --janela 10 --saida relatorio.txt

Projeto de estudo com dados sintéticos. Não é uma ferramenta de
produção nem experiência profissional em SOC.
"""

import argparse
import csv
import sys
from collections import defaultdict
from datetime import datetime, timedelta

FORMATO_DATA = "%Y-%m-%d %H:%M:%S"


def carregar_eventos(caminho):
    """Lê o CSV e devolve a lista de eventos ordenada por horário."""
    eventos = []
    with open(caminho, newline="", encoding="utf-8") as arquivo:
        leitor = csv.DictReader(arquivo)
        for linha in leitor:
            eventos.append(
                {
                    "timestamp": datetime.strptime(
                        linha["timestamp"].strip(), FORMATO_DATA
                    ),
                    "ip": linha["ip"].strip(),
                    "usuario": linha["usuario"].strip(),
                    "resultado": linha["resultado"].strip().lower(),
                }
            )
    eventos.sort(key=lambda evento: evento["timestamp"])
    return eventos


def detectar_forca_bruta(eventos, limite=5, janela_minutos=10):
    """Identifica IPs suspeitos de força bruta.

    Um IP é suspeito quando tem pelo menos `limite` falhas no total
    ou pelo menos `limite` falhas dentro de qualquer janela de
    `janela_minutos` minutos.
    """
    falhas_por_ip = defaultdict(list)
    for evento in eventos:
        if evento["resultado"] == "falha":
            falhas_por_ip[evento["ip"]].append(evento["timestamp"])

    janela = timedelta(minutes=janela_minutos)
    suspeitos = {}
    for ip, horarios in falhas_por_ip.items():
        horarios.sort()
        # Maior número de falhas dentro de qualquer janela (sliding window).
        maior_na_janela = 0
        inicio = 0
        for fim in range(len(horarios)):
            while horarios[fim] - horarios[inicio] > janela:
                inicio += 1
            maior_na_janela = max(maior_na_janela, fim - inicio + 1)
        if len(horarios) >= limite or maior_na_janela >= limite:
            suspeitos[ip] = {
                "total_falhas": len(horarios),
                "maior_na_janela": maior_na_janela,
                "primeira": min(horarios),
                "ultima": max(horarios),
            }
    return falhas_por_ip, suspeitos


def gerar_relatorio(eventos, falhas_por_ip, suspeitos, limite, janela_minutos):
    """Monta o relatório de triagem em texto."""
    total = len(eventos)
    sucessos = sum(1 for e in eventos if e["resultado"] == "sucesso")
    falhas = total - sucessos

    linhas = []
    linhas.append("RELATÓRIO DE TRIAGEM — LOGS DE AUTENTICAÇÃO")
    linhas.append("=" * 48)
    linhas.append(f"Total de eventos: {total}")
    linhas.append(f"Logins com sucesso: {sucessos}")
    linhas.append(f"Falhas de login: {falhas}")
    if eventos:
        linhas.append(
            f"Período analisado: {eventos[0]['timestamp']} até "
            f"{eventos[-1]['timestamp']}"
        )
    linhas.append("")

    linhas.append("FALHAS POR IP (ordem decrescente)")
    linhas.append("-" * 48)
    ranking = sorted(
        falhas_por_ip.items(), key=lambda item: len(item[1]), reverse=True
    )
    if not ranking:
        linhas.append("Nenhuma falha registrada.")
    for ip, horarios in ranking:
        linhas.append(f"{ip}: {len(horarios)} falha(s)")
    linhas.append("")

    linhas.append(
        f"POSSÍVEIS TENTATIVAS DE FORÇA BRUTA "
        f"(limite: {limite} falhas em {janela_minutos} min)"
    )
    linhas.append("-" * 48)
    if not suspeitos:
        linhas.append("Nenhum IP atingiu o limite.")
    for ip, dados in sorted(
        suspeitos.items(),
        key=lambda item: item[1]["total_falhas"],
        reverse=True,
    ):
        linhas.append(f"IP suspeito: {ip}")
        linhas.append(f"  Total de falhas: {dados['total_falhas']}")
        linhas.append(
            f"  Maior rajada em {janela_minutos} min: "
            f"{dados['maior_na_janela']} falha(s)"
        )
        linhas.append(
            f"  Primeira falha: {dados['primeira']} | "
            f"Última falha: {dados['ultima']}"
        )
        linhas.append(
            "  Ação sugerida: investigar o IP e avaliar bloqueio "
            "temporário; verificar se houve login com sucesso após "
            "as falhas."
        )
    linhas.append("")
    linhas.append(
        "Observação: este relatório é uma triagem inicial. "
        "A decisão de escalar ou encerrar o caso depende de "
        "contexto adicional (o IP é conhecido? houve acesso "
        "bem-sucedido? o usuário reconhece as tentativas?)."
    )
    return "\n".join(linhas)


def main():
    parser = argparse.ArgumentParser(
        description="Analisa logs de autenticação e detecta força bruta."
    )
    parser.add_argument("arquivo", help="Arquivo CSV com os eventos")
    parser.add_argument(
        "--limite",
        type=int,
        default=5,
        help="Mínimo de falhas para considerar um IP suspeito (padrão: 5)",
    )
    parser.add_argument(
        "--janela",
        type=int,
        default=10,
        help="Janela em minutos para a detecção de rajada (padrão: 10)",
    )
    parser.add_argument(
        "--saida",
        default=None,
        help="Arquivo para salvar o relatório (opcional)",
    )
    args = parser.parse_args()

    try:
        eventos = carregar_eventos(args.arquivo)
    except FileNotFoundError:
        print(f"Erro: arquivo não encontrado: {args.arquivo}", file=sys.stderr)
        return 1
    except (KeyError, ValueError) as erro:
        print(f"Erro ao ler o CSV: {erro}", file=sys.stderr)
        return 1

    falhas_por_ip, suspeitos = detectar_forca_bruta(
        eventos, limite=args.limite, janela_minutos=args.janela
    )
    relatorio = gerar_relatorio(
        eventos, falhas_por_ip, suspeitos, args.limite, args.janela
    )

    if args.saida:
        with open(args.saida, "w", encoding="utf-8") as arquivo:
            arquivo.write(relatorio + "\n")
        print(f"Relatório salvo em: {args.saida}")
    else:
        print(relatorio)
    return 0


if __name__ == "__main__":
    sys.exit(main())
