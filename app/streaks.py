from datetime import date, timedelta


def current_and_longest(days: set[date], today: date) -> tuple[int, int]:
    """The streak that is still alive, and the longest run ever.

    The current streak counts back from today. If today is not ticked yet, it counts back from
    yesterday, so an unticked today does not break a streak that is still going.
    """
    start = today if today in days else today - timedelta(days=1)
    current = 0
    while start - timedelta(days=current) in days:
        current += 1

    longest = 0
    run = 0
    previous: date | None = None
    for day in sorted(days):
        run = run + 1 if previous is not None and day - previous == timedelta(days=1) else 1
        longest = max(longest, run)
        previous = day
    return current, longest
