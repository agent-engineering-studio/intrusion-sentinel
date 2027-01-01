#!/usr/bin/env python3
"""Makes cities.tsv, the positions of the cities on the page's map (specs/017-azure-map-lines), from GeoNames' files.

GeoNames, licence CC BY 4.0: named in NOTICE and on the map. A person downloads three files of its export into one
folder: cities1000.zip, admin1CodesASCII.txt, countryInfo.txt. This script contacts nobody. Then:

    python3 src/IntrusionSentinel.Server/Data/make-cities.py <that folder>

What goes in: every city from 50,000 people, the capital and the five largest of each country, the towns below, where the large cloud
providers have data centres, and every other place of the same name in the same country: a name that repeats must be
known to repeat, or the map would choose one. A few cities also go in by the English name a log uses (ALSO).
In one state a city of 50,000 people or more hides a place of its name that is twenty times smaller: the log cannot tell them
apart, and the city is the likely one. A place whose people GeoNames does not know (0) may be large: it is hidden only by a
seat of a higher rank.
"""
import csv
import io
import pathlib
import sys
import unicodedata
import zipfile

LARGE = 50_000
OF_EACH_COUNTRY = 5
FAR_LARGER = 20
RANK = {"PPLC": 0, "PPLA": 1, "PPLA2": 2, "PPLA3": 3, "PPLA4": 4, "PPLA5": 5}
FOLD = str.maketrans({"-": " ", "\u2019": "'", "ł": "l", "ı": "i", "ø": "o", "đ": "d", "ð": "d", "ß": "ss", "æ": "ae", "œ": "oe"})

# Country code, name as GeoNames writes it.
TOWNS = """
US Ashburn|US Sterling|US Reston|US Herndon|US Chantilly|US Manassas|US Leesburg|US Boydton|US Culpeper|US Warrenton
US Richmond|US Columbus|US Dublin|US Hilliard|US New Albany|US Lancaster|US Boardman|US Umatilla|US Hermiston
US The Dalles|US Prineville|US Hillsboro|US Portland|US Quincy|US Moses Lake|US East Wenatchee|US Seattle|US Tukwila
US Des Moines|US West Des Moines|US Altoona|US Council Bluffs|US Cheyenne|US Papillion|US Omaha|US Chicago
US Northlake|US Elk Grove Village|US Aurora|US San Antonio|US Dallas|US Plano|US Midlothian|US Red Oak|US Fort Worth
US Phoenix|US Goodyear|US El Mirage|US Mesa|US Chandler|US Las Vegas|US Henderson|US Reno|US Salt Lake City
US Eagle Mountain|US West Jordan|US San Jose|US Santa Clara|US San Francisco|US Fremont|US Los Angeles|US El Segundo
US Atlanta|US Douglasville|US Lithia Springs|US Suwanee|US Moncks Corner|US Lenoir|US Forest City|US Maiden
US Clarksville|US Gallatin|US Bridgeport|US Huntsville|US Pryor|US Kansas City|US Newark|US Secaucus|US Clifton
US Piscataway|US Buffalo|US Miami|US Denver|US Ridgeville
CA Beauharnois|CA Montréal|CA Québec|CA Toronto|CA Calgary
IE Dublin|IE Clondalkin|IE Blanchardstown|NL Amsterdam|NL Middenmeer|NL Delfzijl|NL Groningen|NL Haarlem|BE Saint-Ghislain
DE Frankfurt am Main|DE Falkenstein|DE Nuremberg|DE Limburg an der Lahn|DE Berlin|DE Magdeburg|FR Paris|FR Gravelines
FR Roubaix|FR Strasbourg|FR Marseille|GB London|GB Slough|GB Cardiff|GB Newport|IT Milan|IT Cornaredo|IT Settimo Milanese
IT Rho|IT Arezzo|IT Turin|ES Madrid|ES Zaragoza|ES Huesca|PT Sines|CH Zürich|CH Geneva|AT Vienna|PL Warsaw
SE Gävle|SE Sandviken|SE Staffanstorp|SE Luleå|SE Eskilstuna|SE Västerås|SE Katrineholm|SE Stockholm|FI Hamina|FI Helsinki
DK Fredericia|DK Copenhagen|NO Oslo|NO Stavanger|IS Reykjavík
JP Tokyo|JP Osaka|JP Inzai|KR Seoul|KR Busan|TW Changhua|SG Singapore|HK Hong Kong|MY Johor Bahru|ID Jakarta|IN Pune
IN Mumbai|IN Hyderabad|IN Chennai|AU Sydney|AU Melbourne|AU Canberra|NZ Auckland|BR São Paulo|BR Campinas|CL Quilicura
CL Santiago|MX Santiago de Querétaro|ZA Johannesburg|ZA Cape Town|AE Dubai|AE Abu Dhabi|QA Doha|IL Tel Aviv|BH Manama
"""

# The same, then the other name a log may use. It is given to the largest place of the first name.
ALSO = """
US New York City=New York|US The Bronx=Bronx|CA Québec=Quebec City|MX Santiago de Querétaro=Querétaro City
DE Köln=Cologne|DE Hannover=Hanover|BE Gent=Ghent|BE Brugge=Bruges|ES Sevilla=Seville|DK Århus=Aarhus
TW Taoyuan=Taoyuan District|MN Ulan Bator=Ulaanbaatar
"""


def key(name):
    """A name as the program compares it (Key in CloudCities.cs): the two must stay the same."""
    plain = "".join(c for c in unicodedata.normalize("NFD", name) if not unicodedata.combining(c)).lower()
    words = plain.translate(FOLD).split()
    return " ".join("saint" if w in ("st", "st.") else w for w in words)


def rows(text):
    return csv.reader(io.StringIO(text), delimiter="\t", quoting=csv.QUOTE_NONE)


def main(folder, target):
    countries = {r[0]: r[4] for r in rows((folder / "countryInfo.txt").read_text("utf-8")) if r and not r[0].startswith("#")}
    states = {r[0]: r[1] for r in rows((folder / "admin1CodesASCII.txt").read_text("utf-8")) if len(r) > 2}
    with zipfile.ZipFile(folder / "cities1000.zip") as z:
        text = z.read("cities1000.txt").decode("utf-8")

    places, capitals = [], set()
    for r in rows(text):
        # name, latitude, longitude, kind of place, country, first-level division, people
        name, lat, lon, code, country, state, people = r[1], float(r[4]), float(r[5]), r[7], r[8], r[10], int(r[14] or 0)
        # A section of a city, a place that is gone or a historical one is not where a log says a caller is.
        if code in ("PPLX", "PPLH", "PPLQ", "PPLW", "PPLCH") or country not in countries:
            continue
        if code == "PPLC":
            capitals.add((country, key(name)))
        places.append((country, states.get(f"{country}.{state}", ""), name, lat, lon, people, code))

    also = [(t.strip()[:2], *t.strip()[3:].split("=")) for line in ALSO.split("\n") for t in line.split("|") if t.strip()]
    for country, name, other in also:
        same = [p for p in places if p[0] == country and key(p[2]) == key(name)]
        if same:
            first = max(same, key=lambda p: p[5])
            places.append((country, first[1], other, *first[3:]))
        else:
            print(f"not found, by this name: {country} {name}", file=sys.stderr)

    towns = {(t.strip()[:2], key(t.strip()[3:])) for line in TOWNS.split("\n") for t in line.split("|") if t.strip()}
    largest = {}
    for p in sorted(places, key=lambda p: -p[5]):
        most = largest.setdefault(p[0], [])
        if len(most) < OF_EACH_COUNTRY:
            most.append((p[0], key(p[2])))
    wanted = towns | capitals | {(c, key(other)) for c, _, other in also} | {n for names in largest.values() for n in names} | {(p[0], key(p[2])) for p in places if p[5] >= LARGE}
    missing = sorted(towns - {(p[0], key(p[2])) for p in places})
    if missing:
        print("not found, by these names: " + ", ".join(f"{c} {n}" for c, n in missing), file=sys.stderr)

    # Two entries of one name in one state within a few kilometres are one place: the one with more people stays.
    kept = {}
    for p in sorted(places, key=lambda p: -p[5]):
        if (p[0], key(p[2])) not in wanted:
            continue
        same = kept.setdefault((p[0], p[1], key(p[2])), [])
        if all(abs(p[3] - q[3]) > 0.3 or abs(p[4] - q[4]) > 0.3 for q in same):
            same.append(p)
    for name, same in kept.items():
        first = same[0]
        if first[5] >= LARGE and all(first[5] >= FAR_LARGER * q[5] if q[5] else RANK.get(first[6], 9) < RANK.get(q[6], 9) for q in same[1:]):
            del same[1:]
    unclear = sorted({f"{c} {s} {n}" for (c, s, n), same in kept.items() if len(same) > 1 and (c, n) in towns})
    if unclear:
        print("towns whose name repeats in one state, so never placed there: " + ", ".join(unclear), file=sys.stderr)
    lines = sorted(f"{countries[p[0]]}\t{p[1]}\t{p[2]}\t{p[3]:.3f}\t{p[4]:.3f}" for same in kept.values() for p in same)
    header = "# Made by make-cities.py from GeoNames, CC BY 4.0. Country, state, city, latitude, longitude."
    target.write_text("\n".join([header, *lines]) + "\n", "utf-8")
    print(f"{len(lines)} places, {target.stat().st_size // 1024} KB: {target}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(pathlib.Path(sys.argv[1]), pathlib.Path(__file__).with_name("cities.tsv"))
