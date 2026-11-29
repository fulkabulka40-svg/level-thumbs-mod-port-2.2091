#pragma once
#include <Geode/Geode.hpp>

namespace compat {
    struct EclipseToggler {};

    inline geode::Result<std::optional<EclipseToggler>> getEclipse() {
        return geode::Ok(std::nullopt);
    }
}
