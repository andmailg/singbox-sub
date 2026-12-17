"""Единый конфиг RKN-фильтра: ASN_LIST + CIDR_LIST + CIDR_URLS.

Все статические данные для RKN-фильтра собраны здесь,
чтобы можно было хешировать одним файлом.
"""

# Внешние списки по ссылке: по одному IP или CIDR в строке, # — комментарий
CIDR_URLS: list[str] = [
    "https://antifilter.network/download/ip.lst",
    "https://antifilter.download/list/allyouneed.lst",
]

# ASN, диапазоны которых собираются через RIPEstat API
ASN_LIST: list[str] = [
    #"AS12876",
    #"AS13335",
    #"AS16276",
    #"AS20473",
    #"AS24940",
    #"AS31898",
    #"AS54113",
    #"AS63023",
    #"AS63949",
    #"AS141995",
    #"AS212238",
]

# CIDR для ASN
CIDR_LIST: dict[str, list[str]] = {
#    "AS396982": [
#        "23.227.43.0/24", "38.196.181.0/24", "23.227.42.0/24", "34.95.16.0/20", "34.51.0.0/17", "35.201.176.0/20",
#    ],
}
