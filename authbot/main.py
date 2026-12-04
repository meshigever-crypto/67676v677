# language: Python 3.11, file: main.py
# runs the Discord bot and the auth API in one asyncio process
import asyncio

from aiohttp import web

import api
import bot as bot_module
import config
import db


async def main() -> None:
    if not config.DISCORD_TOKEN:
        raise SystemExit("DISCORD_TOKEN is not set")
    if len(config.TOKEN_SECRET) < 16:
        raise SystemExit("TOKEN_SECRET must be set, 16+ chars")
    if not config.ADMIN_IDS:
        print("warning: ADMIN_IDS is empty — every command will refuse")

    db.init()

    runner = web.AppRunner(api.build_app())
    await runner.setup()
    site = web.TCPSite(runner, config.API_HOST, config.API_PORT)
    await site.start()
    print(f"auth api listening on {config.API_HOST}:{config.API_PORT}")

    try:
        await bot_module.bot.start(config.DISCORD_TOKEN)
    finally:
        await runner.cleanup()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
