"""``pulseops alert``: send a test alert and read the delivery history (ARCHITECTURE §8.6, §11).

Both commands call ``AlertDeliveryService`` in-process (ADR-1). ``alert test`` exits 0 when
the webhook accepted the test, 10 when the delivery failed (it is still recorded), 4 when no
webhook is configured (``webhook_not_configured``) and 8 when the database is unavailable.
"""

from typing import Annotated, Final

import typer

from pulseops.cli.output import print_alert_deliveries, print_alert_delivery, print_json
from pulseops.cli.runtime import handle_errors, run_async, session_factory_scope
from pulseops.core.clock import SystemClock
from pulseops.core.config import get_settings
from pulseops.domain.enums import AlertDeliveryStatus
from pulseops.schemas.alerts import AlertDeliveryRead
from pulseops.schemas.common import MAX_PAGE_LIMIT, Page
from pulseops.services.alert_deliveries import AlertDeliveryService

app = typer.Typer(
    name="alert", help="Test the alert webhook and read its delivery history.", no_args_is_help=True
)

# The same "completed, but the outcome was not success" exit code as `monitor check` (§9.1).
DELIVERY_FAILED_EXIT_CODE: Final = 10
DEFAULT_DELIVERIES_LIMIT: Final = 25

JsonOpt = Annotated[bool, typer.Option("--json", help="Print machine-readable JSON.")]


async def _send_test() -> AlertDeliveryRead:
    settings = get_settings()
    async with session_factory_scope() as session_factory:
        return await AlertDeliveryService(session_factory, SystemClock(), settings).send_test()


async def _list(
    status: AlertDeliveryStatus | None, limit: int, offset: int
) -> Page[AlertDeliveryRead]:
    settings = get_settings()
    async with session_factory_scope() as session_factory:
        service = AlertDeliveryService(session_factory, SystemClock(), settings)
        return await service.list(status=status, limit=limit, offset=offset)


@app.command("test")
def send_test_command(ctx: typer.Context, as_json: JsonOpt = False) -> None:
    """Send a harmless test alert to PULSEOPS_ALERT_WEBHOOK_URL. Exits 10 if delivery failed."""
    with handle_errors(ctx):
        delivery = run_async(_send_test())
    if as_json:
        print_json(delivery)
    else:
        print_alert_delivery(delivery)
    if delivery.status is not AlertDeliveryStatus.DELIVERED:
        raise typer.Exit(code=DELIVERY_FAILED_EXIT_CODE)


@app.command("deliveries")
def deliveries_command(
    ctx: typer.Context,
    limit: Annotated[
        int, typer.Option("--limit", min=1, max=MAX_PAGE_LIMIT, help="Deliveries to show.")
    ] = DEFAULT_DELIVERIES_LIMIT,
    offset: Annotated[int, typer.Option("--offset", min=0, help="Deliveries to skip.")] = 0,
    status: Annotated[
        AlertDeliveryStatus | None,
        typer.Option("--status", help="Only delivered or failed deliveries.", show_default=False),
    ] = None,
    as_json: JsonOpt = False,
) -> None:
    """List webhook alert deliveries, newest first."""
    with handle_errors(ctx):
        page = run_async(_list(status, limit, offset))
    if as_json:
        print_json(page)
    else:
        print_alert_deliveries(page)
