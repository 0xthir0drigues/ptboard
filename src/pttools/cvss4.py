"""Score CVSS 4.0 (MacroVector) a partir do vetor.

Algoritmo e tabelas do calculador de referência do FIRST
(https://github.com/FIRSTdotorg/cvss-v4-calculator), BSD-2-Clause.
Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors.

Esta porta em Python existe para o relatório mostrar o score sem depender
do PyPI. O vetor continua sendo validado em models.py; aqui só se calcula.
"""
from __future__ import annotations

import math
from typing import Dict, List, Optional

# Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors
# SPDX-License-Identifier: BSD-2-Clause
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice, this
#    list of conditions and the following disclaimer.
# 2. Redistributions in binary form must reproduce the above copyright notice,
#    this list of conditions and the following disclaimer in the documentation
#    and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
# AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
# DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
# SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
# CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
# OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
# OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

_BASE = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")

_LOOKUP = {
    "000000": 10, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5,
    "000021": 9.2, "000100": 10, "000101": 9.6, "000110": 9.3, "000111": 8.7,
    "000120": 9.1, "000121": 8.1, "000200": 9.3, "000201": 9, "000210": 8.9,
    "000211": 8, "000220": 8.1, "000221": 6.8, "001000": 9.8, "001001": 9.5,
    "001010": 9.5, "001011": 9.2, "001020": 9, "001021": 8.4, "001100": 9.3,
    "001101": 9.2, "001110": 8.9, "001111": 8.1, "001120": 8.1, "001121": 6.5,
    "001200": 8.8, "001201": 8, "001210": 7.8, "001211": 7, "001220": 6.9,
    "001221": 4.8, "002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9,
    "002111": 6.9, "002121": 5, "002201": 6.9, "002211": 5.5, "002221": 2.7,
    "010000": 9.9, "010001": 9.7, "010010": 9.5, "010011": 9.2, "010020": 9.2,
    "010021": 8.5, "010100": 9.5, "010101": 9.1, "010110": 9, "010111": 8.3,
    "010120": 8.4, "010121": 7.1, "010200": 9.2, "010201": 8.1, "010210": 8.2,
    "010211": 7.1, "010220": 7.2, "010221": 5.3, "011000": 9.5, "011001": 9.3,
    "011010": 9.2, "011011": 8.5, "011020": 8.5, "011021": 7.3, "011100": 9.2,
    "011101": 8.2, "011110": 8, "011111": 7.2, "011120": 7, "011121": 5.9,
    "011200": 8.4, "011201": 7, "011210": 7.1, "011211": 5.2, "011220": 5,
    "011221": 3, "012001": 8.6, "012011": 7.5, "012021": 5.2, "012101": 7.1,
    "012111": 5.2, "012121": 2.9, "012201": 6.3, "012211": 2.9, "012221": 1.7,
    "100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1,
    "100021": 8.1, "100100": 9.4, "100101": 8.9, "100110": 8.6, "100111": 7.4,
    "100120": 7.7, "100121": 6.4, "100200": 8.7, "100201": 7.5, "100210": 7.4,
    "100211": 6.3, "100220": 6.3, "100221": 4.9, "101000": 9.4, "101001": 8.9,
    "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7, "101100": 8.6,
    "101101": 7.6, "101110": 7.4, "101111": 5.8, "101120": 5.9, "101121": 5,
    "101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2,
    "101221": 2.5, "102001": 8.3, "102011": 7, "102021": 5.4, "102101": 6.5,
    "102111": 5.8, "102121": 2.6, "102201": 5.3, "102211": 2.1, "102221": 1.3,
    "110000": 9.5, "110001": 9, "110010": 8.8, "110011": 7.6, "110020": 7.6,
    "110021": 7, "110100": 9, "110101": 7.7, "110110": 7.5, "110111": 6.2,
    "110120": 6.1, "110121": 5.3, "110200": 7.7, "110201": 6.6, "110210": 6.8,
    "110211": 5.9, "110220": 5.2, "110221": 3, "111000": 8.9, "111001": 7.8,
    "111010": 7.6, "111011": 6.7, "111020": 6.2, "111021": 5.8, "111100": 7.4,
    "111101": 5.9, "111110": 5.7, "111111": 5.7, "111120": 4.7, "111121": 2.3,
    "111200": 6.1, "111201": 5.2, "111210": 5.7, "111211": 2.9, "111220": 2.4,
    "111221": 1.6, "112001": 7.1, "112011": 5.9, "112021": 3, "112101": 5.8,
    "112111": 2.6, "112121": 1.5, "112201": 2.3, "112211": 1.3, "112221": 0.6,
    "200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5,
    "200021": 5.8, "200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1,
    "200120": 5.6, "200121": 3.4, "200200": 7, "200201": 5.4, "200210": 5.2,
    "200211": 4, "200220": 4, "200221": 2.2, "201000": 8.5, "201001": 7.5,
    "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1, "201100": 7.2,
    "201101": 5.7, "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9,
    "201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9,
    "201221": 0.8, "202001": 6.4, "202011": 5.1, "202021": 2, "202101": 4.7,
    "202111": 2.1, "202121": 1.1, "202201": 2.4, "202211": 0.9, "202221": 0.4,
    "210000": 8.8, "210001": 7.5, "210010": 7.3, "210011": 5.3, "210020": 6,
    "210021": 5, "210100": 7.3, "210101": 5.5, "210110": 5.9, "210111": 4,
    "210120": 4.1, "210121": 2, "210200": 5.4, "210201": 4.3, "210210": 4.5,
    "210211": 2.2, "210220": 2, "210221": 1.1, "211000": 7.5, "211001": 5.5,
    "211010": 5.8, "211011": 4.5, "211020": 4, "211021": 2.1, "211100": 6.1,
    "211101": 5.1, "211110": 4.8, "211111": 1.8, "211120": 2, "211121": 0.9,
    "211200": 4.6, "211201": 1.8, "211210": 1.7, "211211": 0.7, "211220": 0.8,
    "211221": 0.2, "212001": 5.3, "212011": 2.4, "212021": 1.4, "212101": 2.4,
    "212111": 1.2, "212121": 0.5, "212201": 1, "212211": 0.3, "212221": 0.1,
}

# Vetores de severidade máxima dentro de cada equivalence class.
_MAX_COMPOSED = {
    1: {
        "0": ["AV:N/PR:N/UI:N/"],
        "1": ["AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"],
        "2": ["AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"],
    },
    2: {
        "0": ["AC:L/AT:N/"],
        "1": ["AC:H/AT:N/", "AC:L/AT:P/"],
    },
    3: {
        "0": {
            "0": ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"],
            "1": ["VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/",
                  "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"],
        },
        "1": {
            "0": ["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/",
                  "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"],
            "1": ["VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/",
                  "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/",
                  "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/",
                  "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/",
                  "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/"],
        },
        "2": {
            "1": ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"],
        },
    },
    4: {
        "0": ["SC:H/SI:S/SA:S/"],
        "1": ["SC:H/SI:H/SA:H/"],
        "2": ["SC:L/SI:L/SA:L/"],
    },
    5: {
        "0": ["E:A/"],
        "1": ["E:P/"],
        "2": ["E:U/"],
    },
}

# Profundidade de cada EQ (a tabela do FIRST já soma 1).
_MAX_SEVERITY = {
    "eq1": {"0": 1, "1": 4, "2": 5},
    "eq2": {"0": 1, "1": 2},
    "eq3eq6": {
        "0": {"0": 7, "1": 6},
        "1": {"0": 8, "1": 8},
        "2": {"1": 10},
    },
    "eq4": {"0": 6, "1": 5, "2": 4},
}

_LEVELS = {
    "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
    "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
    "UI": {"N": 0.0, "P": 0.1, "A": 0.2},
    "AC": {"L": 0.0, "H": 0.1},
    "AT": {"N": 0.0, "P": 0.1},
    "VC": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VI": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SC": {"H": 0.1, "L": 0.2, "N": 0.3},
    "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "IR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}

_DISTANCE_METRICS = (
    "AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA", "SC", "SI", "SA", "CR", "IR", "AR",
)


class CvssError(ValueError):
    """Vetor CVSS 4.0 que passou da regex mas não tem score na tabela."""


def parse_vector(vector: str) -> Dict[str, str]:
    """Quebra 'CVSS:4.0/AV:N/...' em métricas. Ausentes ficam como X."""
    text = (vector or "").strip()
    parts = text.split("/")
    if not parts or parts[0] != "CVSS:4.0":
        raise CvssError("vetor não começa com CVSS:4.0")
    metrics: Dict[str, str] = {}
    for part in parts[1:]:
        if ":" not in part:
            raise CvssError(f"métrica inválida: {part}")
        key, _, val = part.partition(":")
        metrics[key] = val
    for key in _BASE:
        if key not in metrics:
            raise CvssError(f"métrica base ausente: {key}")
    return metrics


def _effective(metrics: Dict[str, str], metric: str) -> str:
    """Valor efetivo: X de ameaça/ambiente cai no pior caso; M* substitui a base."""
    selected = metrics.get(metric, "X")
    if metric == "E" and selected == "X":
        return "A"
    if metric in ("CR", "IR", "AR") and selected == "X":
        return "H"
    modified = metrics.get("M" + metric)
    if modified is not None and modified != "X":
        return modified
    return selected


def _macro_vector(metrics: Dict[str, str]) -> str:
    av, pr, ui = (_effective(metrics, "AV"), _effective(metrics, "PR"),
                  _effective(metrics, "UI"))
    if av == "N" and pr == "N" and ui == "N":
        eq1 = "0"
    elif (av == "N" or pr == "N" or ui == "N") and av != "P":
        eq1 = "1"
    else:
        eq1 = "2"

    ac, at = _effective(metrics, "AC"), _effective(metrics, "AT")
    eq2 = "0" if ac == "L" and at == "N" else "1"

    vc, vi, va = (_effective(metrics, "VC"), _effective(metrics, "VI"),
                  _effective(metrics, "VA"))
    if vc == "H" and vi == "H":
        eq3 = "0"
    elif vc == "H" or vi == "H" or va == "H":
        eq3 = "1"
    else:
        eq3 = "2"

    if _effective(metrics, "MSI") == "S" or _effective(metrics, "MSA") == "S":
        eq4 = "0"
    elif (_effective(metrics, "SC") == "H" or _effective(metrics, "SI") == "H"
          or _effective(metrics, "SA") == "H"):
        eq4 = "1"
    else:
        eq4 = "2"

    exploit = _effective(metrics, "E")
    eq5 = {"A": "0", "P": "1", "U": "2"}.get(exploit, "0")

    high_req = (
        (_effective(metrics, "CR") == "H" and vc == "H")
        or (_effective(metrics, "IR") == "H" and vi == "H")
        or (_effective(metrics, "AR") == "H" and va == "H")
    )
    eq6 = "0" if high_req else "1"
    return eq1 + eq2 + eq3 + eq4 + eq5 + eq6


def _lookup(macro: str) -> float:
    if macro not in _LOOKUP:
        return math.nan
    return float(_LOOKUP[macro])


def _pick(blob: str, metric: str) -> str:
    token = metric + ":"
    index = blob.find(token)
    if index < 0:
        raise CvssError(f"vetor máximo sem {metric}")
    rest = blob[index + len(token):]
    slash = rest.find("/")
    return rest if slash < 0 else rest[:slash]


def _distances(metrics: Dict[str, str], max_vector: str) -> Dict[str, float]:
    out = {}
    for metric in _DISTANCE_METRICS:
        current = _effective(metrics, metric)
        highest = _pick(max_vector, metric)
        try:
            out[metric] = _LEVELS[metric][current] - _LEVELS[metric][highest]
        except KeyError as exc:
            raise CvssError(f"valor de {metric} fora da tabela") from exc
    return out


def _eq_maxes(macro: str, eq: int) -> List[str]:
    level = macro[eq - 1]
    try:
        slot = _MAX_COMPOSED[eq][level]
        if eq == 3:
            return slot[macro[5]]
        return slot
    except KeyError as exc:
        raise CvssError(f"macrovector {macro} sem vetor máximo na EQ{eq}") from exc


def _next(macro: str, index: int, delta: int = 1) -> str:
    chars = list(macro)
    chars[index] = str(int(chars[index]) + delta)
    return "".join(chars)


def _round1(value: float) -> float:
    """Uma casa decimal, meio para cima, como Math.round do calculador FIRST."""
    return math.floor(value * 10.0 + 0.5) / 10.0


def score(vector: str) -> float:
    """Retorna o score CVSS 4.0 (0.0–10.0) do vetor."""
    metrics = parse_vector(vector)
    impacts = ("VC", "VI", "VA", "SC", "SI", "SA")
    if all(_effective(metrics, metric) == "N" for metric in impacts):
        return 0.0

    macro = _macro_vector(metrics)
    value = _lookup(macro)
    if math.isnan(value):
        raise CvssError(f"macrovector {macro} sem score na tabela FIRST")

    eq = [int(ch) for ch in macro]
    lower = {
        1: _lookup(_next(macro, 0)),
        2: _lookup(_next(macro, 1)),
        4: _lookup(_next(macro, 3)),
        5: _lookup(_next(macro, 4)),
    }
    if eq[2] == 0 and eq[5] == 0:
        left = _lookup(_next(macro, 5))
        right = _lookup(_next(macro, 2))
        # Igual ao calculador: comparação com NaN é falsa e fica o da direita.
        lower[36] = left if left > right else right
    elif eq[2] == 1 and eq[5] == 1:
        lower[36] = _lookup(_next(macro, 2))
    elif eq[2] == 0 and eq[5] == 1:
        lower[36] = _lookup(_next(macro, 2))
    elif eq[2] == 1 and eq[5] == 0:
        lower[36] = _lookup(_next(macro, 5))
    else:
        # EQ3=2 e EQ6=1 não tem macro imediatamente abaixo; o calculador
        # avança as duas dimensões e o lookup devolve NaN.
        lower[36] = _lookup(_bump_both(macro))

    max_vectors: List[str] = []
    for a in _eq_maxes(macro, 1):
        for b in _eq_maxes(macro, 2):
            for c in _eq_maxes(macro, 3):
                for d in _eq_maxes(macro, 4):
                    for e in _eq_maxes(macro, 5):
                        max_vectors.append(a + b + c + d + e)

    distances: Optional[Dict[str, float]] = None
    for max_vector in max_vectors:
        distances = _distances(metrics, max_vector)
        if all(item >= 0 for item in distances.values()):
            break
    if distances is None:
        raise CvssError("nenhum vetor máximo para comparar")

    def _sum(*keys: str) -> float:
        return sum(distances[key] for key in keys)

    depth1 = _MAX_SEVERITY["eq1"][macro[0]] * 0.1
    depth2 = _MAX_SEVERITY["eq2"][macro[1]] * 0.1
    depth36 = _MAX_SEVERITY["eq3eq6"][macro[2]][macro[5]] * 0.1
    depth4 = _MAX_SEVERITY["eq4"][macro[3]] * 0.1

    pieces = []

    def _consider(available: float, distance: float, depth: float) -> None:
        if math.isnan(available):
            return
        pieces.append(available * (distance / depth))

    _consider(value - lower[1], _sum("AV", "PR", "UI"), depth1)
    _consider(value - lower[2], _sum("AC", "AT"), depth2)
    _consider(value - lower[36], _sum("VC", "VI", "VA", "CR", "IR", "AR"), depth36)
    _consider(value - lower[4], _sum("SC", "SI", "SA"), depth4)
    # EQ5 entra na média com proporção zero: é o que o calculador FIRST faz.
    if not math.isnan(lower[5]):
        pieces.append(0.0)

    mean = sum(pieces) / len(pieces) if pieces else 0.0
    result = min(10.0, max(0.0, value - mean))
    return _round1(result)


def _bump_both(macro: str) -> str:
    stepped = _next(macro, 2)
    return _next(stepped, 5)


def score_or_none(vector: str) -> Optional[float]:
    """Score, ou None se o vetor estiver vazio ou fora da tabela."""
    if not (vector or "").strip():
        return None
    try:
        return score(vector)
    except CvssError:
        return None


def format_cvss(vector: str) -> str:
    """Vetor com o score, para o corpo do achado. Sem score, devolve o vetor."""
    text = (vector or "").strip()
    if not text:
        return ""
    value = score_or_none(text)
    if value is None:
        return text
    return f"{text} — {value:.1f}"
