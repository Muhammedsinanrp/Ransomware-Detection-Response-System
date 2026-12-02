"""Run the local RDRS dashboard."""

import uvicorn


def main():
    uvicorn.run(
        "app.api.main:app",
        host="127.0.0.1",
        port=8000,
        reload=False,
        proxy_headers=False,
    )


if __name__ == "__main__":
    main()
