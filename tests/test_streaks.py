from datetime import date, timedelta

from app.streaks import current_and_longest

TODAY = date(2026, 11, 26)


def days_ago(*offsets: int) -> set[date]:
    return {TODAY - timedelta(days=offset) for offset in offsets}


def test_no_checks_means_no_streak():
    assert current_and_longest(set(), TODAY) == (0, 0)


def test_checked_today_counts_as_current():
    assert current_and_longest(days_ago(0), TODAY) == (1, 1)


def test_unticked_today_keeps_yesterdays_streak_alive():
    assert current_and_longest(days_ago(1, 2, 3), TODAY) == (3, 3)


def test_a_missed_day_ends_the_current_streak():
    # Ticked 2 and 3 days ago, missed yesterday and today.
    assert current_and_longest(days_ago(2, 3), TODAY) == (0, 2)


def test_longest_can_be_an_old_streak():
    # Five in a row long ago, then one today.
    old = days_ago(10, 11, 12, 13, 14)
    assert current_and_longest(old | days_ago(0), TODAY) == (1, 5)


def test_gaps_split_runs():
    assert current_and_longest(days_ago(0, 1, 5, 6, 7), TODAY) == (2, 3)
