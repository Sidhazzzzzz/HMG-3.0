"""Concurrent launcher for HMG 3.0 HTTP, SSH, SMB, and Redis deception services."""

from __future__ import annotations

import asyncio
import logging
import signal

from honeypots.http_decoy import create_uvicorn_server
from honeypots.redis_decoy import start_redis_decoy
from honeypots.smb_decoy import start_smb_decoy
from honeypots.ssh_decoy import start_ssh_decoy

logger = logging.getLogger("hmg.honeypots.runner")


async def run_all_decoys() -> None:
    """Start HTTP, SSH, SMB, and Redis decoys concurrently with clean shutdown."""
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()

    def _request_stop() -> None:
        logger.info("Shutdown signal received, stopping all decoys...")
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _request_stop)
        except NotImplementedError:  # pragma: no cover
            pass

    http_server = create_uvicorn_server()
    ssh_server = await start_ssh_decoy()
    smb_server = await start_smb_decoy()
    redis_server = await start_redis_decoy()

    http_task = asyncio.create_task(http_server.serve(), name="http-decoy")
    ssh_task = asyncio.create_task(ssh_server.wait_closed(), name="ssh-decoy")
    smb_task = asyncio.create_task(smb_server.serve_forever(), name="smb-decoy")
    redis_task = asyncio.create_task(redis_server.serve_forever(), name="redis-decoy")
    stop_task = asyncio.create_task(stop_event.wait(), name="stop-signal")

    try:
        await asyncio.wait(
            [http_task, ssh_task, smb_task, redis_task, stop_task],
            return_when=asyncio.FIRST_COMPLETED,
        )
    finally:
        http_server.should_exit = True
        ssh_server.close()
        smb_server.close()
        redis_server.close()

        for task in (stop_task, redis_task, smb_task, ssh_task):
            if not task.done():
                task.cancel()

        await asyncio.gather(
            http_task,
            ssh_task,
            smb_task,
            redis_task,
            ssh_server.wait_closed(),
            smb_server.wait_closed(),
            redis_server.wait_closed(),
            return_exceptions=True,
        )
        logger.info("All deception services stopped.")


def main() -> None:
    """CLI entry point for launching all honeypot decoys."""
    from honeypots.common import validate_ingest_key_config

    validate_ingest_key_config()
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    try:
        asyncio.run(run_all_decoys())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
