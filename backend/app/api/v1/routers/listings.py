from datetime import date, datetime, time, timezone
from decimal import Decimal, ROUND_HALF_UP

from app.api.v1.routers.draft_photos import key as draft_photo_key, lock_owner
from app.api.v1.models.models import Listing, ListingImage
from fastapi import Response, APIRouter, File, HTTPException, Query, Request, UploadFile, status
from sqlalchemy import func, select

from app.api.v1.dependencies import CurrentUser, DbDep, ListingServiceDep
from app.api.v1.models.models import ConversationParticipant, GenderPreference, PropertyType, UserRole
from app.api.v1.schemas.schemas import (
    ListingCreateRequest,
    ListingDraftRequest,
    ListingResponse,
    ListingSearchParams,
    ListingUpdateRequest,
    MessageResponse,
    PaginatedResponse,
    PublicListingResponse,
)
from app.core.rate_limit import LISTING_LIMIT, limiter

router = APIRouter(prefix="/listings", tags=["Listings"])


@router.get("/public", response_model=PaginatedResponse[PublicListingResponse], summary="Public landing page listings")
async def public_listings(
    response: Response,
    listing_service: ListingServiceDep,
    city: str | None = Query(default=None, min_length=1, max_length=100),
    area: str | None = Query(default=None, min_length=1, max_length=100),
    property_type: PropertyType | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=3, ge=1, le=30),
) -> PaginatedResponse[PublicListingResponse]:
    response.headers["Cache-Control"] = "no-store"
    return await listing_service.search_public_listings(ListingSearchParams(
        city=city, area=area, property_type=property_type,
        page=page, page_size=page_size, sort_by="created_at", sort_order="desc",
    ))


@router.post(
    "",
    response_model=ListingResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a listing",
    description="Only users with the **Lister** or **Admin** role may create listings.",
    responses={
        403: {"description": "Insufficient role"},
        422: {"description": "Validation error"},
    },
)
@limiter.limit(LISTING_LIMIT)
async def create_listing(
    request: Request,
    response: Response,
    body: ListingCreateRequest,
    current_user: CurrentUser,
    listing_service: ListingServiceDep,
) -> ListingResponse:
    return await listing_service.create_listing(body, current_user)


@router.get(
    "",
    response_model=PaginatedResponse[ListingResponse],
    summary="Search / list listings",
    description="Filter, sort, and paginate available listings.",
)
async def search_listings(
    listing_service: ListingServiceDep,
    _current_user: CurrentUser,
    city: str | None = Query(default=None),
    min_rent: int | None = Query(default=None, ge=0),
    max_rent: int | None = Query(default=None, ge=0),
    gender_preference: GenderPreference | None = Query(default=None),
    property_type: PropertyType | None = Query(default=None),
    available_from: str | None = Query(default=None),
    sort_by: str = Query(default="created_at", pattern=r"^(created_at|monthly_rent|view_count)$"),
    sort_order: str = Query(default="desc", pattern=r"^(asc|desc)$"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
) -> PaginatedResponse[ListingResponse]:
    from datetime import datetime

    params = ListingSearchParams(
        city=city,
        min_rent=min_rent,
        max_rent=max_rent,
        gender_preference=gender_preference,
        property_type=property_type,
        available_from=datetime.fromisoformat(available_from) if available_from else None,
        sort_by=sort_by,
        sort_order=sort_order,
        page=page,
        page_size=page_size,
    )
    return await listing_service.search_listings(params)


@router.get(
    "/me",
    response_model=list[ListingResponse],
    summary="Get my listings",
)
async def get_my_listings(
    current_user: CurrentUser,
    listing_service: ListingServiceDep,
) -> list[ListingResponse]:
    return await listing_service.get_my_listings(current_user)


@router.get("/draft", response_model=ListingDraftRequest)
async def get_listing_draft(current_user: CurrentUser, response: Response) -> ListingDraftRequest:
    if current_user.role not in (UserRole.LISTER, UserRole.ADMIN):
        raise HTTPException(status_code=403, detail="Only listers may manage listing drafts.")
    response.headers["Cache-Control"] = "no-store"
    return ListingDraftRequest.model_validate(current_user.listing_draft or {})


@router.put("/draft", response_model=ListingDraftRequest)
async def save_listing_draft(body: ListingDraftRequest, current_user: CurrentUser, db: DbDep, response: Response) -> ListingDraftRequest:
    if current_user.role not in (UserRole.LISTER, UserRole.ADMIN):
        raise HTTPException(status_code=403, detail="Only listers may manage listing drafts.")
    current_user.listing_draft = body.model_dump(mode="json")
    await db.flush()
    response.headers["Cache-Control"] = "no-store"
    return body


@router.post("/draft/publish", status_code=201)
async def publish_draft(current_user: CurrentUser, db: DbDep):
    owner = await lock_owner(db, current_user.id)
    draft = ListingDraftRequest.model_validate(owner.listing_draft or {})
    photos = owner.draft_photos or []
    if not (draft.property_type and draft.bathrooms and draft.furnishing
            and len(draft.title.strip()) >= 10 and len(draft.description.strip()) >= 20):
        raise HTTPException(422, "Complete the property details before publishing.")
    if not all(value.strip() for value in (draft.state, draft.city, draft.area, draft.address)) or draft.latitude is None:
        raise HTTPException(422, "Complete the location and place your map pin before publishing.")
    if not draft.rent_amount or not draft.payment_period or not draft.availability_status:
        raise HTTPException(422, "Complete price and availability before publishing.")
    if draft.availability_status == "from_date" and not draft.move_in_date:
        raise HTTPException(422, "Choose a move-in date before publishing.")
    if not 3 <= len(photos) <= 12:
        raise HTTPException(422, "Upload between 3 and 12 photos before publishing.")

    months = {"monthly": 1, "quarterly": 3, "yearly": 12}[draft.payment_period]
    monthly = Decimal(str(draft.rent_amount)) * 100 / months
    listing = Listing(
        owner_id=owner.id, title=draft.title.strip(), description=draft.description.strip(),
        property_type=draft.property_type, address=draft.area, city=draft.city, state=draft.state,
        country="Nigeria", private_location=draft.model_dump(include={"address", "postcode", "latitude", "longitude"}),
        monthly_rent=int(monthly.to_integral_value(rounding=ROUND_HALF_UP)),
        security_deposit=round(Decimal(str(draft.caution_deposit or 0)) * 100),
        amenities=",".join(draft.amenities),
        available_from=datetime.combine(draft.move_in_date, time.min, tzinfo=timezone.utc)
        if draft.availability_status == "from_date" else None,
        rental_details=draft.model_dump(mode="json", include={
            "bathrooms", "furnishing", "landmark", "rent_amount", "payment_period", "service_charge",
            "agreement_fee", "legal_fee", "caution_deposit", "facility_notes", "availability_status",
        }),
    )
    listing.images = [
        ListingImage(storage_key=draft_photo_key(owner.id, photo["id"]), sort_order=index,
                     is_primary=index == 0, original_filename=photo["name"],
                     content_type="image/jpeg", file_size=photo.get("size", 0))
        for index, photo in enumerate(photos)
    ]
    db.add(listing)
    owner.listing_draft = None
    owner.draft_photos = None
    await db.flush()
    return {"id": listing.id}


@router.get("/analytics", summary="Seven-day performance report for the signed-in lister")
async def listing_analytics(current_user: CurrentUser, db: DbDep, response: Response, end_date: date | None = None, listing_id: str | None = Query(default=None, min_length=1, max_length=36)):
    from app.api.v1.services.listing_analytics import weekly_report

    if current_user.role not in (UserRole.LISTER, UserRole.ADMIN):
        raise HTTPException(status_code=403, detail="Only listers may access listing analytics.")
    today = datetime.now(timezone.utc).date()
    end = end_date or today
    if end > today or end.year < 2000:
        raise HTTPException(status_code=422, detail="Choose a report date between 2000 and today.")
    response.headers["Cache-Control"] = "no-store"
    report = await weekly_report(db, current_user.id, end, listing_id)
    if listing_id and not report["properties"]:
        raise HTTPException(status_code=404, detail="Listing not found.")
    return report


@router.get("/workspace-summary", summary="Lister conversation totals")
async def workspace_summary(current_user: CurrentUser, db: DbDep, response: Response) -> dict[str, int]:
    if current_user.role not in (UserRole.LISTER, UserRole.ADMIN):
        raise HTTPException(status_code=403, detail="Only listers may access this workspace.")
    response.headers["Cache-Control"] = "no-store"
    total, unread = (await db.execute(select(
        func.count(ConversationParticipant.id),
        func.coalesce(func.sum(ConversationParticipant.unread_count), 0),
    ).where(
        ConversationParticipant.user_id == current_user.id,
        ConversationParticipant.is_archived.is_(False),
    ))).one()
    return {"conversations": total, "unread_messages": unread}


@router.get(
    "/{listing_id}",
    response_model=ListingResponse,
    summary="Get listing by ID",
    responses={404: {"description": "Listing not found"}},
)
async def get_listing(
    listing_id: str,
    listing_service: ListingServiceDep,
    _current_user: CurrentUser,
) -> ListingResponse:
    return await listing_service.get_listing(listing_id)


@router.patch(
    "/{listing_id}",
    response_model=ListingResponse,
    summary="Update listing",
    responses={
        403: {"description": "Not the listing owner"},
        404: {"description": "Listing not found"},
    },
)
async def update_listing(
    listing_id: str,
    body: ListingUpdateRequest,
    current_user: CurrentUser,
    listing_service: ListingServiceDep,
) -> ListingResponse:
    return await listing_service.update_listing(listing_id, body, current_user)


@router.delete(
    "/{listing_id}",
    response_model=MessageResponse,
    summary="Delete listing (soft delete)",
    responses={
        403: {"description": "Not the listing owner"},
        404: {"description": "Listing not found"},
    },
)
async def delete_listing(
    listing_id: str,
    current_user: CurrentUser,
    listing_service: ListingServiceDep,
) -> MessageResponse:
    await listing_service.delete_listing(listing_id, current_user)
    return MessageResponse(message="Listing deleted.")


@router.post(
    "/{listing_id}/images",
    response_model=None,
    status_code=status.HTTP_201_CREATED,
    summary="Upload listing image",
    description=(
        "Upload an image for a listing. "
        "Maximum 10 images per listing. "
        "Thumbnail is generated asynchronously."
    ),
    responses={
        400: {"description": "Max images reached or invalid file"},
        413: {"description": "File too large"},
        415: {"description": "Unsupported media type"},
    },
)
@limiter.limit(LISTING_LIMIT)
async def upload_listing_image(
    request: Request,
    response: Response,
    listing_id: str,
    current_user: CurrentUser,
    listing_service: ListingServiceDep,
    file: UploadFile = File(...),
) -> dict:
    return await listing_service.upload_image(listing_id, file, current_user)


@router.delete(
    "/{listing_id}/images/{image_id}",
    response_model=MessageResponse,
    summary="Delete listing image",
)
async def delete_listing_image(
    listing_id: str,
    image_id: str,
    current_user: CurrentUser,
    listing_service: ListingServiceDep,
) -> MessageResponse:
    await listing_service.delete_image(listing_id, image_id, current_user)
    return MessageResponse(message="Image deleted.")
