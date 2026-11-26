"""The habit list: add, tick today, delete."""
from datetime import date

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from .models import Check, Habit, User
from .streaks import current_and_longest
from .web import check_csrf, current_user, get_db, render, to

router = APIRouter()
MAX_HABIT_NAME = 80


def owned_habit(db: Session, user: User, habit_id: int) -> Habit:
    habit = db.get(Habit, habit_id)
    # Someone else's habit looks exactly like a missing one.
    if habit is None or habit.user_id != user.id:
        raise HTTPException(status_code=404, detail="No such habit.")
    return habit


@router.get("/")
def home(request: Request, user: User | None = Depends(current_user)) -> Response:
    if user is None:
        return to("/login")
    today = date.today()
    rows = []
    for habit in user.habits:
        days = {check.day for check in habit.checks}
        current, longest = current_and_longest(days, today)
        rows.append({"id": habit.id, "name": habit.name, "done_today": today in days,
                     "current": current, "longest": longest})
    return render(request, "index.html", {"title": "Today", "habits": rows, "max_name": MAX_HABIT_NAME},
                  user=user)


@router.post("/habits", dependencies=[Depends(check_csrf)])
def create_habit(name: str = Form(""), user: User | None = Depends(current_user),
                 db: Session = Depends(get_db)) -> Response:
    if user is None:
        return to("/login")
    cleaned = name.strip()
    if 0 < len(cleaned) <= MAX_HABIT_NAME:
        db.add(Habit(user_id=user.id, name=cleaned))
        db.commit()
    return to("/")


@router.post("/habits/{habit_id}/toggle", dependencies=[Depends(check_csrf)])
def toggle_today(habit_id: int, user: User | None = Depends(current_user),
                 db: Session = Depends(get_db)) -> Response:
    if user is None:
        return to("/login")
    habit = owned_habit(db, user, habit_id)
    today = date.today()
    existing = next((check for check in habit.checks if check.day == today), None)
    if existing is None:
        db.add(Check(habit_id=habit.id, day=today))
    else:
        db.delete(existing)
    db.commit()
    return to("/")


@router.post("/habits/{habit_id}/delete", dependencies=[Depends(check_csrf)])
def delete_habit(habit_id: int, user: User | None = Depends(current_user),
                 db: Session = Depends(get_db)) -> Response:
    if user is None:
        return to("/login")
    db.delete(owned_habit(db, user, habit_id))
    db.commit()
    return to("/")
