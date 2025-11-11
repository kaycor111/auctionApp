from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, ConfigDict
from typing import Optional, List
from datetime import datetime, timedelta, timezone
from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy import (
    create_engine, Column, String, Integer, DateTime, Boolean,
    ForeignKey, CheckConstraint, Index, select, func
)
from sqlalchemy.orm import declarative_base, relationship, Session
import uuid

# ================== CONFIG ==================

DATABASE_URL = "postgresql://postgres:261083@localhost:5432/auction_db"  # Postgres url
JWT_SECRET_KEY = "kaynana"
JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

engine = create_engine(DATABASE_URL, echo=False, future=True)
Base = declarative_base()
pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/token")


def get_db():
    db = Session(bind=engine, future=True)
    try:
        yield db
    finally:
        db.close()


def gen_uuid():
    return str(uuid.uuid4())


# ================== MODELS ==================

class User(Base):
    __tablename__ = "users"

    user_id = Column(String, primary_key=True, default=gen_uuid)
    username = Column(String, unique=True, nullable=False)
    password_hash = Column(String, nullable=False)
    first_name = Column(String)
    last_name = Column(String)
    address_street = Column(String)
    address_number = Column(String)
    address_city = Column(String)
    address_country = Column(String)
    address_postal_code = Column(String)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class Item(Base):
    __tablename__ = "items"

    item_id = Column(String, primary_key=True, default=gen_uuid)
    seller_id = Column(String, ForeignKey("users.user_id"), nullable=False)
    title = Column(String, nullable=False)
    description = Column(String)
    keywords = Column(String)
    quantity = Column(Integer, default=1)
    condition = Column(String)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    seller = relationship("User")


class Auction(Base):
    __tablename__ = "auctions"

    auction_id = Column(String, primary_key=True, default=gen_uuid)
    item_id = Column(String, ForeignKey("items.item_id"), nullable=False)
    auction_type = Column(String, nullable=False)  # 'FORWARD' or 'DUTCH'
    start_price = Column(Integer, nullable=False)
    reserve_price = Column(Integer)
    current_price = Column(Integer)
    start_time = Column(DateTime(timezone=True), nullable=False,
                        default=lambda: datetime.now(timezone.utc))
    end_time = Column(DateTime(timezone=True))  # forward expiry / dutch L
    dutch_step = Column(Integer)  # price decrement
    dutch_step_interval_seconds = Column(Integer)
    status = Column(String, nullable=False, default="RUNNING")  # RUNNING, ENDED, CANCELLED
    winner_user_id = Column(String, ForeignKey("users.user_id"))
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        CheckConstraint("auction_type in ('FORWARD','DUTCH')"),
    )

    item = relationship("Item")
    winner = relationship("User", foreign_keys=[winner_user_id])


class Bid(Base):
    __tablename__ = "bids"

    bid_id = Column(String, primary_key=True, default=gen_uuid)
    auction_id = Column(String, ForeignKey("auctions.auction_id"), nullable=False)
    bidder_id = Column(String, ForeignKey("users.user_id"), nullable=False)
    amount = Column(Integer, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    withdrawn = Column(Boolean, default=False)

    auction = relationship("Auction")
    bidder = relationship("User")


Index("idx_auctions_status_endtime", Auction.status, Auction.end_time)
Index("idx_bids_auction_created_at", Bid.auction_id, Bid.created_at.desc())


# ================== SCHEMAS ==================

class UserCreate(BaseModel):
    username: str
    password: str
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    address_street: Optional[str] = None
    address_number: Optional[str] = None
    address_city: Optional[str] = None
    address_country: Optional[str] = None
    address_postal_code: Optional[str] = None


class UserOut(BaseModel):
    user_id: str
    username: str
    model_config = ConfigDict(from_attributes=True)



class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


class ItemCreate(BaseModel):
    title: str
    description: Optional[str] = None
    keywords: Optional[str] = None
    quantity: int = 1
    condition: Optional[str] = None


class ItemOut(BaseModel):
    item_id: str
    title: str
    description: Optional[str]

    model_config = ConfigDict(from_attributes=True)


class AuctionCreate(BaseModel):
    item_id: str
    auction_type: str  # FORWARD or DUTCH
    start_price: int
    end_time: Optional[datetime] = None  # for forward (L) and dutch expiry
    reserve_price: Optional[int] = None
    dutch_step: Optional[int] = None
    dutch_step_interval_seconds: Optional[int] = None


class AuctionOut(BaseModel):
    auction_id: str
    item_id: str
    auction_type: str
    current_price: int
    status: str
    time_remaining_seconds: Optional[int]

    model_config = ConfigDict(from_attributes=True)


class BidRequest(BaseModel):
    amount: int


# ================== AUTH HELPERS ==================

def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def create_access_token(user_id: str) -> str:
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode = {"sub": user_id, "exp": expire}
    return jwt.encode(to_encode, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


def get_current_user(
    db: Session = Depends(get_db),
    token: str = Depends(oauth2_scheme)
) -> User:
    cred_exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        user_id: str = payload.get("sub")
        if user_id is None:
            raise cred_exc
    except JWTError:
        raise cred_exc

    user = db.get(User, user_id)
    if user is None:
        raise cred_exc
    return user


# ================== DUTCH PRICE ==================

def compute_dutch_price(a: Auction, now: datetime) -> int:
    if not a.dutch_step or not a.dutch_step_interval_seconds:
        return a.current_price or a.start_price
    if now < a.start_time:
        return a.start_price
    elapsed = (now - a.start_time).total_seconds()
    steps = int(elapsed // a.dutch_step_interval_seconds)
    price = a.start_price - steps * a.dutch_step
    if a.reserve_price is not None:
        price = max(price, a.reserve_price)
    return max(price, 0)


def compute_time_remaining(a: Auction, now: datetime) -> Optional[int]:
    if not a.end_time:
        return None
    diff = int((a.end_time - now).total_seconds())
    return diff if diff > 0 else 0


# ================== APP ==================

from contextlib import asynccontextmanager

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    Base.metadata.create_all(bind=engine)
    yield
    # Shutdown (nothing for now)

app = FastAPI(
    title="Auction Backend (UC1-3)",
    lifespan=lifespan,
)

# ========== UC1: SIGN-UP & SIGN-IN ==========

@app.post("/auth/signup", response_model=UserOut, status_code=201)
def signup(user_in: UserCreate, db: Session = Depends(get_db)):
    existing = db.execute(
        select(User).where(User.username == user_in.username)
    ).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=400, detail="Username already taken")

    user = User(
        username=user_in.username,
        password_hash=get_password_hash(user_in.password),
        first_name=user_in.first_name,
        last_name=user_in.last_name,
        address_street=user_in.address_street,
        address_number=user_in.address_number,
        address_city=user_in.address_city,
        address_country=user_in.address_country,
        address_postal_code=user_in.address_postal_code,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@app.post("/auth/token", response_model=Token)
def login(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db)
):
    user = db.execute(
        select(User).where(User.username == form_data.username)
    ).scalar_one_or_none()

    if not user or not verify_password(form_data.password, user.password_hash):
        raise HTTPException(status_code=400, detail="Incorrect username or password")

    token = create_access_token(user.user_id)
    return Token(access_token=token)


# ========== UC2: BROWSE CATALOGUE & ITEM SELECTION ==========

@app.post("/items", response_model=ItemOut, status_code=201)
def create_item(
    item_in: ItemCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    # any authenticated user can be a seller
    item = Item(
        seller_id=current_user.user_id,
        title=item_in.title,
        description=item_in.description,
        keywords=item_in.keywords,
        quantity=item_in.quantity,
        condition=item_in.condition,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return item


@app.get("/items", response_model=List[AuctionOut])
def list_active_auctions(
    keyword: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """
    Returns all RUNNING auctions (for UC2.2) with:
    - auction_id, item_id, auction_type, current_price, time_remaining
    """
    now = datetime.now(timezone.utc)

    stmt = (
        select(Auction)
        .join(Item, Auction.item_id == Item.item_id)
        .where(Auction.status == "RUNNING")
    )

    if keyword:
        kw = f"%{keyword.lower()}%"
        stmt = stmt.where(
            func.lower(Item.title).like(kw) |
            func.lower(Item.description).like(kw) |
            func.lower(Item.keywords).like(kw)
        )

    auctions = db.execute(stmt).scalars().all()
    out = []

    for a in auctions:
        curr_price = a.current_price or a.start_price
        if a.auction_type == "DUTCH":
            curr_price = compute_dutch_price(a, now)
        time_rem = compute_time_remaining(a, now)
        out.append(AuctionOut(
            auction_id=a.auction_id,
            item_id=a.item_id,
            auction_type=a.auction_type,
            current_price=curr_price,
            status=a.status,
            time_remaining_seconds=time_rem
        ))
    return out


@app.get("/items/{item_id}", response_model=List[AuctionOut])
def get_item_auctions(item_id: str, db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    stmt = select(Auction).where(
        Auction.item_id == item_id,
        Auction.status == "RUNNING"
    )
    auctions = db.execute(stmt).scalars().all()
    if not auctions:
        raise HTTPException(status_code=404, detail="No running auctions for this item")
    out = []
    for a in auctions:
        curr_price = a.current_price or a.start_price
        if a.auction_type == "DUTCH":
            curr_price = compute_dutch_price(a, now)
        time_rem = compute_time_remaining(a, now)
        out.append(AuctionOut(
            auction_id=a.auction_id,
            item_id=a.item_id,
            auction_type=a.auction_type,
            current_price=curr_price,
            status=a.status,
            time_remaining_seconds=time_rem
        ))
    return out


# ========== UC3: BIDDING (FORWARD & DUTCH) ==========

@app.post("/auctions", response_model=AuctionOut, status_code=201)
def create_auction(
    auction_in: AuctionCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    item = db.get(Item, auction_in.item_id)
    if not item:
        raise HTTPException(status_code=404, detail="Item not found")
    if item.seller_id != current_user.user_id:
        raise HTTPException(status_code=403, detail="Not owner of item")

    if auction_in.auction_type not in ("FORWARD", "DUTCH"):
        raise HTTPException(status_code=400, detail="Invalid auction type")

    if auction_in.auction_type == "DUTCH":
        if not auction_in.dutch_step or not auction_in.dutch_step_interval_seconds:
            raise HTTPException(
                status_code=400,
                detail="Dutch auctions require dutch_step and dutch_step_interval_seconds"
            )

    a = Auction(
        item_id=auction_in.item_id,
        auction_type=auction_in.auction_type,
        start_price=auction_in.start_price,
        current_price=auction_in.start_price,
        reserve_price=auction_in.reserve_price,
        end_time=auction_in.end_time,
        dutch_step=auction_in.dutch_step,
        dutch_step_interval_seconds=auction_in.dutch_step_interval_seconds,
        status="RUNNING",
    )
    db.add(a)
    db.commit()
    db.refresh(a)

    now = datetime.now(timezone.utc)
    time_rem = compute_time_remaining(a, now)
    return AuctionOut(
        auction_id=a.auction_id,
        item_id=a.item_id,
        auction_type=a.auction_type,
        current_price=a.current_price,
        status=a.status,
        time_remaining_seconds=time_rem
    )


@app.post("/auctions/{auction_id}/bid", response_model=AuctionOut)
def place_bid(
    auction_id: str,
    bid_req: BidRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    now = datetime.now(timezone.utc)

    # atomic via SELECT ... FOR UPDATE inside transaction
    with db.begin():
        a = db.execute(
            select(Auction)
            .where(Auction.auction_id == auction_id)
            .with_for_update()
        ).scalar_one_or_none()

        if not a:
            raise HTTPException(status_code=404, detail="Auction not found")
        if a.auction_type != "FORWARD":
            raise HTTPException(status_code=400, detail="Use /buy-now for Dutch auctions")
        if a.status != "RUNNING":
            raise HTTPException(status_code=400, detail="Auction not running")

        if a.end_time and now >= a.end_time:
            a.status = "ENDED"
            db.add(a)
            raise HTTPException(status_code=400, detail="Auction has ended")

        current_price = a.current_price or a.start_price
        if bid_req.amount <= current_price:
            raise HTTPException(
                status_code=400,
                detail=f"Bid must be > current price ({current_price})"
            )

        # record bid
        b = Bid(
            auction_id=a.auction_id,
            bidder_id=current_user.user_id,
            amount=bid_req.amount
        )
        db.add(b)

        # update auction
        a.current_price = bid_req.amount
        db.add(a)

    db.refresh(a)
    time_rem = compute_time_remaining(a, now)
    return AuctionOut(
        auction_id=a.auction_id,
        item_id=a.item_id,
        auction_type=a.auction_type,
        current_price=a.current_price,
        status=a.status,
        time_remaining_seconds=time_rem
    )


@app.post("/auctions/{auction_id}/buy-now", response_model=AuctionOut)
def buy_now(
    auction_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    now = datetime.now(timezone.utc)

    with db.begin():
        a = db.execute(
            select(Auction)
            .where(Auction.auction_id == auction_id)
            .with_for_update()
        ).scalar_one_or_none()

        if not a:
            raise HTTPException(status_code=404, detail="Auction not found")
        if a.auction_type != "DUTCH":
            raise HTTPException(status_code=400, detail="buy-now only for Dutch auctions")
        if a.status != "RUNNING":
            raise HTTPException(status_code=400, detail="Auction not running")

        if a.end_time and now >= a.end_time:
            a.status = "ENDED"
            db.add(a)
            raise HTTPException(status_code=400, detail="Auction expired")

        curr_price = compute_dutch_price(a, now)

        a.current_price = curr_price
        a.winner_user_id = current_user.user_id
        a.status = "ENDED"
        db.add(a)

    db.refresh(a)
    return AuctionOut(
        auction_id=a.auction_id,
        item_id=a.item_id,
        auction_type=a.auction_type,
        current_price=a.current_price,
        status=a.status,
        time_remaining_seconds=0
    )

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=True)

