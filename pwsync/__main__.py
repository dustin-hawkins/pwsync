import os

import uvicorn

if __name__ == "__main__":
    uvicorn.run("pwsync.app:create_app", factory=True, host=os.environ.get("PWSYNC_HOST", "0.0.0.0"),
                port=int(os.environ.get("PWSYNC_PORT", "8080")), proxy_headers=True,
                forwarded_allow_ips=os.environ.get("PWSYNC_TRUSTED_PROXIES", "127.0.0.1"))
