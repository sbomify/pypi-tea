"""TEA 0.4.0 compatibility routes, retaining the older wire shapes and offset paging.

TEA 1.0.0 keeps its own router, keyset pagination, sorting and download semantics.
The two share lookups and model builders; libtea handles legacy serialization.
"""

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Query
from libtea.discovery import parse_tei, purl_from_tei
from libtea.exceptions import TeaDiscoveryError
from libtea.models import Artifact, Collection, ComponentReleaseWithCollection, IdentifierType
from libtea.server import tea_datetime_serializer, to_wire

from pypi_tea import analytics, store, tea
from pypi_tea.config import LEGACY_TEA_VERSION, settings
from pypi_tea.lookup import read
from pypi_tea.routes.tea import _component, _entity, _product_release, _resolve_purl, download_artifact, not_found


# Leave room for a 100-row page within SQLite's signed 64-bit listing positions.
def _legacy_paging(
    pageOffset: int = Query(0, ge=0, le=2**63 - 101),
    pageSize: int = Query(100, ge=1, le=10000),
) -> tuple[int, int]:
    return pageOffset, min(pageSize, 100)


def _with_download_urls(model: Any) -> Any:
    """0.4.0 formats need a URL; 1.0.0's server-hosted formats intentionally have none."""
    if isinstance(model, (list, tuple)):
        return [_with_download_urls(item) for item in model]
    if isinstance(model, Artifact):
        url = f"{settings.server_root_url}/v{LEGACY_TEA_VERSION}/artifact/{model.uuid}/download"
        return model.model_copy(update={"formats": tuple(f.model_copy(update={"url": url}) for f in model.formats)})
    if isinstance(model, Collection):
        return model.model_copy(update={"artifacts": tuple(_with_download_urls(a) for a in model.artifacts)})
    if isinstance(model, ComponentReleaseWithCollection):
        return model.model_copy(update={"latest_collection": _with_download_urls(model.latest_collection)})
    return model


def build_router() -> APIRouter:
    """Build the 0.4.0 compatibility API."""
    api = APIRouter()

    def wire(model: Any) -> Any:
        return to_wire(_with_download_urls(model), legacy=True)

    def page(results: list[Any], offset: int, size: int, total: int) -> dict[str, Any]:
        """One page of already-serialized results, out of `total` starting at `offset`."""
        return {
            "timestamp": tea_datetime_serializer(datetime.now(UTC)),
            "pageStartIndex": offset,
            "pageSize": size,
            "totalResults": total,
            "results": results,
        }

    def single(result: Any, offset: int, size: int) -> dict[str, Any]:
        """A one-item search result, respecting the requested offset."""
        return page([result] if offset == 0 else [], offset, size, 1)

    @api.get("/discovery")
    async def discovery(tei: str | None = Query(None), purl: str | None = Query(None)) -> Any:
        if tei is None or purl is not None:
            return not_found()
        if tei is not None:
            try:
                tei_type, _domain, _identifier = parse_tei(tei)
            except TeaDiscoveryError:
                return not_found()
            if tei_type != "purl":
                analytics.capture(
                    "sbom_lookup_failed", {"source": "discovery", "reason": "unsupported_tei", "tei_type": tei_type}
                )
                return not_found()
            try:
                purl = purl_from_tei(tei)
            except TeaDiscoveryError:
                return not_found()
        assert purl is not None
        resolved = await _resolve_purl(purl, "discovery")
        if resolved is None:
            return not_found()
        release, _ = resolved
        return wire(tea.discovery_info(release.name, release.version))

    @api.get("/products")
    async def list_or_search_products(
        idType: str | None = Query(None),
        idValue: str | None = Query(None),
        paged: tuple[int, int] = Depends(_legacy_paging),
    ) -> Any:
        offset, size = paged
        if idType and idValue:
            if idType != IdentifierType.PURL:
                return page([], offset, size, 0)
            resolved = await _resolve_purl(idValue, "products")
            if resolved is not None:
                return single(wire(tea.product(resolved[0].name)), offset, size)
            try:
                name, _, _ = tea.parse_purl(idValue)
            except ValueError:
                return page([], offset, size, 0)
            if await read(store.product_exists, name):
                return single(wire(tea.product(name)), offset, size)
            return page([], offset, size, 0)
        names = await read(store.list_products, offset, size)
        total = await read(store.count_products)
        return page([wire(tea.product(n)) for n in names], offset, size, total)

    @api.get("/product/{uuid}")
    async def get_product(uuid: str) -> Any:
        entity = await _entity(uuid, "product")
        return not_found() if entity is None else wire(tea.product(entity.name))

    @api.get("/product/{uuid}/releases")
    async def get_product_releases(uuid: str, paged: tuple[int, int] = Depends(_legacy_paging)) -> Any:
        offset, size = paged
        entity = await _entity(uuid, "product")
        if entity is None:
            return not_found()
        versions = await read(store.product_release_versions, entity.name)
        results = []
        for version in versions[offset : offset + size]:
            release = await read(store.get_release, entity.name, version)
            if release is not None:
                results.append(wire(tea.product_release(release)))
        return page(results, offset, size, len(versions))

    @api.get("/productReleases")
    async def list_or_search_product_releases(
        idType: str | None = Query(None),
        idValue: str | None = Query(None),
        paged: tuple[int, int] = Depends(_legacy_paging),
    ) -> Any:
        offset, size = paged
        if idType and idValue:
            if idType != IdentifierType.PURL:
                return page([], offset, size, 0)
            resolved = await _resolve_purl(idValue, "productReleases")
            if resolved is None:
                return page([], offset, size, 0)
            release, wheels = resolved
            return single(wire(tea.product_release(release, wheels)), offset, size)
        keys = await read(store.list_release_keys, offset, size)
        total = await read(store.count_listed_releases)
        results = []
        for name, version in keys:
            stored = await read(store.get_release, name, version)
            if stored is not None:
                results.append(wire(tea.product_release(stored)))
        return page(results, offset, size, total)

    @api.get("/productRelease/{uuid}")
    async def get_product_release(uuid: str) -> Any:
        release = await _product_release(uuid)
        if release is None:
            return not_found()
        return wire(tea.product_release(release))

    @api.get("/productRelease/{uuid}/collection/latest")
    async def get_product_release_collection_latest(uuid: str) -> Any:
        release = await _product_release(uuid)
        return not_found() if release is None else wire(tea.product_collection(release))

    @api.get("/productRelease/{uuid}/collections")
    async def get_product_release_collections(uuid: str) -> Any:
        release = await _product_release(uuid)
        return not_found() if release is None else [wire(tea.product_collection(release))]

    @api.get("/productRelease/{uuid}/collection/{version}")
    async def get_product_release_collection_version(uuid: str, version: int) -> Any:
        release = await _product_release(uuid) if version == 1 else None
        return not_found() if release is None else wire(tea.product_collection(release))

    @api.get("/component/{uuid}")
    async def get_component(uuid: str) -> Any:
        found = await _component(uuid, "component")
        return not_found() if found is None else wire(tea.component(found[0].name, found[0].version, found[1].filename))

    @api.get("/component/{uuid}/releases")
    async def get_component_releases(uuid: str) -> Any:
        found = await _component(uuid, "component")
        return not_found() if found is None else [wire(tea.component_release(*found))]

    @api.get("/componentRelease/{uuid}")
    async def get_component_release(uuid: str) -> Any:
        found = await _component(uuid, "component_release")
        return not_found() if found is None else wire(tea.component_release_with_collection(*found))

    @api.get("/componentRelease/{uuid}/collection/latest")
    async def get_component_release_collection_latest(uuid: str) -> Any:
        found = await _component(uuid, "component_release")
        return not_found() if found is None else wire(tea.component_collection(*found))

    @api.get("/componentRelease/{uuid}/collections")
    async def get_component_release_collections(uuid: str) -> Any:
        found = await _component(uuid, "component_release")
        return not_found() if found is None else [wire(tea.component_collection(*found))]

    @api.get("/componentRelease/{uuid}/collection/{coll_version}")
    async def get_component_release_collection_version(uuid: str, coll_version: int) -> Any:
        found = await _component(uuid, "component_release") if coll_version == 1 else None
        return not_found() if found is None else wire(tea.component_collection(*found))

    async def get_artifact(uuid: str) -> Any:
        found = await _component(uuid, "artifact")
        if found is None:
            return not_found()
        release, wheel = found
        sbom = next((s for s in wheel.sboms if s.uuid == uuid), None)
        return not_found() if sbom is None else wire(tea.artifact(release, sbom))

    api.get("/artifact/{uuid}")(get_artifact)
    api.get("/artifact/{uuid}/latest")(get_artifact)
    api.get("/artifact/{uuid}/download")(download_artifact)
    return api
