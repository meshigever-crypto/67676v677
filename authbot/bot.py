# language: Python 3.11, file: bot.py
# Discord admin surface: /createuser, /deleteuser, /activeusers
import time

import discord
from discord import app_commands

import config
import db
import security


def is_admin(interaction: discord.Interaction) -> bool:
    return interaction.user.id in config.ADMIN_IDS


def format_expiry(expires_at: int | None) -> str:
    if expires_at is None:
        return "lifetime"
    left = expires_at - int(time.time())
    if left <= 0:
        return "expired"
    days, rem = divmod(left, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    if days:
        return f"{days}d {hours}h left"
    if hours:
        return f"{hours}h {minutes}m left"
    return f"{minutes}m left"


class AuthBot(discord.Client):
    def __init__(self) -> None:
        intents = discord.Intents.default()
        super().__init__(intents=intents)
        self.tree = app_commands.CommandTree(self)

    async def setup_hook(self) -> None:
        # guild-scoped sync is instant, global sync can take up to an hour
        if config.GUILD_ID:
            guild = discord.Object(id=config.GUILD_ID)
            self.tree.copy_global_to(guild=guild)
            await self.tree.sync(guild=guild)
        else:
            await self.tree.sync()


bot = AuthBot()


@bot.tree.command(name="createuser", description="Create a license account")
@app_commands.describe(
    username="login name",
    password="login password",
    expire="1d, 12h, 30d, 2w, lifetime",
)
async def createuser(
    interaction: discord.Interaction, username: str, password: str, expire: str
) -> None:
    if not is_admin(interaction):
        await interaction.response.send_message("Not authorized.", ephemeral=True)
        return
    await interaction.response.defer(ephemeral=True)

    username = username.strip()
    if len(username) < 3:
        await interaction.followup.send("Username needs at least 3 characters.", ephemeral=True)
        return
    if len(password) < 6:
        await interaction.followup.send("Password needs at least 6 characters.", ephemeral=True)
        return

    try:
        seconds = security.parse_duration(expire)
    except ValueError:
        await interaction.followup.send(
            "Bad duration. Examples: 1d, 12h, 30d, 2w, lifetime.", ephemeral=True
        )
        return

    expires_at = None if seconds is None else int(time.time()) + seconds
    created = db.create_user(
        username, security.hash_password(password), expires_at, str(interaction.user.id)
    )
    if not created:
        await interaction.followup.send(f"User `{username}` already exists.", ephemeral=True)
        return

    await interaction.followup.send(
        f"Created `{username}` — {format_expiry(expires_at)}", ephemeral=True
    )


@bot.tree.command(name="deleteuser", description="Delete a license account")
@app_commands.describe(username="login name", password="the account password")
async def deleteuser(
    interaction: discord.Interaction, username: str, password: str
) -> None:
    if not is_admin(interaction):
        await interaction.response.send_message("Not authorized.", ephemeral=True)
        return
    await interaction.response.defer(ephemeral=True)

    row = db.get_user(username.strip())
    if row is None:
        await interaction.followup.send(f"No user `{username}`.", ephemeral=True)
        return
    if not security.verify_password(password, row["password_hash"]):
        await interaction.followup.send("Password does not match.", ephemeral=True)
        return

    db.delete_user(row["username"], str(interaction.user.id))
    await interaction.followup.send(f"Deleted `{row['username']}`.", ephemeral=True)


@bot.tree.command(name="activeusers", description="List licenses online right now")
async def activeusers(interaction: discord.Interaction) -> None:
    if not is_admin(interaction):
        await interaction.response.send_message("Not authorized.", ephemeral=True)
        return

    rows = db.active_users(config.ONLINE_WINDOW)
    if not rows:
        await interaction.response.send_message("No active users right now.", ephemeral=True)
        return

    now = int(time.time())
    lines = [
        f"`{row['username']}` — {format_expiry(row['expires_at'])}, seen {now - row['last_seen']}s ago"
        for row in rows[:60]
    ]
    body = "\n".join(lines)
    await interaction.response.send_message(
        f"Active users ({len(rows)}):\n{body}", ephemeral=True
    )
