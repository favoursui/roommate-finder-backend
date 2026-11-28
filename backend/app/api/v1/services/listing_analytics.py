from datetime import date, timedelta
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession


async def weekly_report(db: AsyncSession, owner: str, end: date, listing_id: str | None = None) -> dict:
    start = end - timedelta(days=6)
    previous = start - timedelta(days=7)
    params = {"listing_id": listing_id, "owner": owner, "start": start, "previous": previous, "end": end}
    properties = (await db.execute(text("""
        WITH owned AS (
            SELECT id, title, city, state, monthly_rent, is_available FROM listings WHERE owner_id=:owner AND NOT is_deleted
              AND (CAST(:listing_id AS varchar) IS NULL OR id=:listing_id)
        ), views AS (
            SELECT listing_id, sum(views) FILTER (WHERE day >= :start) AS current_views,
                   sum(views) FILTER (WHERE day < :start) AS previous_views
            FROM listing_daily_views JOIN owned ON id=listing_id
            WHERE day BETWEEN :previous AND :end GROUP BY listing_id
        ), saves AS (
            SELECT target_id, count(*) FILTER (WHERE utc_day >= :start) AS current_saves,
                   count(*) FILTER (WHERE utc_day < :start) AS previous_saves
            FROM (SELECT target_id, (created_at AT TIME ZONE 'UTC')::date AS utc_day
                  FROM dashboard_bookmarks JOIN owned ON id=target_id WHERE kind='room') b
            WHERE utc_day BETWEEN :previous AND :end GROUP BY target_id
        )
        SELECT owned.*, coalesce(current_views,0) AS views, coalesce(previous_views,0) AS previous_views,
               coalesce(current_saves,0) AS saves, coalesce(previous_saves,0) AS previous_saves
        FROM owned LEFT JOIN views ON listing_id=id LEFT JOIN saves ON target_id=id
        ORDER BY views DESC, title, id
    """), params)).mappings().all()
    daily = {start + timedelta(days=i): {"views": 0, "inquiries": 0} for i in range(7)}
    for day, views in (await db.execute(text("""
        SELECT day, sum(views) FROM listing_daily_views JOIN listings ON id=listing_id
        WHERE owner_id=:owner AND NOT is_deleted
              AND (CAST(:listing_id AS varchar) IS NULL OR id=:listing_id) AND day BETWEEN :start AND :end GROUP BY day
    """), params)):
        daily[day]["views"] = int(views)

    if listing_id is not None:
        return {"listing_id": listing_id, "start": start, "end": end, "properties": [dict(row) for row in properties],
                "days": [{"date": day, "views": counts["views"], "inquiries": None} for day, counts in daily.items()],
                "breakdown": None, "previous_inquiries": None}

    breakdown = {"new": 0, "responded": 0}
    prior_inquiries = 0
    # A conversation becomes an inquiry on its first incoming message.
    for day, replied, count in (await db.execute(text("""
        WITH threads AS (
            SELECT m.conversation_id, min(m.created_at) FILTER (WHERE sender_id <> :owner) AS first_incoming,
                   max(m.created_at) FILTER (WHERE sender_id = :owner) AS last_reply
            FROM messages m JOIN conversation_participants p ON p.conversation_id=m.conversation_id
            WHERE p.user_id=:owner AND NOT m.is_deleted AND (m.created_at AT TIME ZONE 'UTC')::date <= :end
            GROUP BY m.conversation_id
        )
        SELECT (first_incoming AT TIME ZONE 'UTC')::date AS day, coalesce(last_reply >= first_incoming,false), count(*)
        FROM threads WHERE (first_incoming AT TIME ZONE 'UTC')::date >= :previous GROUP BY 1,2
    """), params)):
        if day < start:
            prior_inquiries += count
        else:
            daily[day]["inquiries"] += count
            breakdown["responded" if replied else "new"] += count
    return {"start": start, "end": end, "properties": [dict(row) for row in properties],
            "days": [{"date": day, **counts} for day, counts in daily.items()],
            "breakdown": breakdown, "previous_inquiries": prior_inquiries}
