import os

from citymind.network.client import SecureHTTPClient, parse_environmental_json
from dotenv import load_dotenv


API_URL = "https://api.openaq.org/v3/locations"

IZMIR_LAT = 38.4237
IZMIR_LON = 27.1428


def discover_izmir_stations():
    load_dotenv()

    api_key = os.getenv("OPENAQ_API_KEY")

    if not api_key:
        raise RuntimeError(
            "OPENAQ_API_KEY is missing from .env"
        )

    headers = {
        "X-API-Key": api_key,
    }

    params = {
        "coordinates": f"{IZMIR_LAT},{IZMIR_LON}",
        "radius": 25000,
        "limit": 100,
        "page": 1,
    }

    print("Searching for air quality stations near Izmir...")

    with SecureHTTPClient("openaq", timeout=30.0) as client:
        response = client.get(
            API_URL,
            headers=headers,
            params=params,
        )

        response.raise_for_status()
        data = parse_environmental_json(response)

    stations = data.get("results")

    if not isinstance(stations, list) or len(stations) > params["limit"] or any(
        not isinstance(station, dict) for station in stations
    ):
        raise ValueError("Missing station results")

    print(f"Stations returned: {len(stations)}")

    if not stations:
        print(
            "No stations returned within 25 km. "
            "This does not prove that Izmir has "
            "no air quality monitoring stations."
        )

    return stations


if __name__ == "__main__":
    discover_izmir_stations()
