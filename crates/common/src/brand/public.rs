/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{BrandScope, ResolvedBrand, text::BrandTexts};
use crate::Server;
use registry::types::EnumImpl;
use serde::{Serialize, Serializer};
use std::{fmt, sync::Arc};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrandImageField {
    Logo,
    LogoDark,
    Icon,
}

pub struct LocalizedBrand {
    brand: Arc<ResolvedBrand>,
    lang: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PublicBrand<'x> {
    #[serde(skip_serializing_if = "Option::is_none")]
    display_name: Option<&'x str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    logo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    logo_dark: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    icon: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    footer_text: Option<&'x str>,
    links: Vec<PublicLink<'x>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cookie_notice: Option<&'x str>,
    hide_powered_by: bool,
}


#[derive(Serialize)]
struct PublicLink<'x> {
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<&'x str>,
    url: &'x str,
}

impl BrandImageField {
    pub fn parse(value: &str) -> Option<Self> {
        hashify::map!(
            value.as_bytes(),
            BrandImageField,
            "logo" => BrandImageField::Logo,
            "logoDark" => BrandImageField::LogoDark,
            "icon" => BrandImageField::Icon,
        )
        .copied()
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            BrandImageField::Logo => "logo",
            BrandImageField::LogoDark => "logoDark",
            BrandImageField::Icon => "icon",
        }
    }
}

impl ResolvedBrand {

    pub fn public_json(&self, lang: &str) -> String {
        serde_json::to_string(&self.public(lang)).unwrap_or_default()
    }

    fn public<'x>(&'x self, lang: &'x str) -> PublicBrand<'x> {
        let BrandTexts {
            display_name,
            footer_text,
            cookie_notice,
        } = self.texts(lang);

        #[cfg(not(feature = "enterprise"))]
        let (logo, logo_dark, icon) = (None, None, None);

        PublicBrand {
            display_name,
            logo,
            logo_dark,
            icon,
            #[cfg(feature = "enterprise")]
            style,
            footer_text,
            links: self
                .links(lang)
                .filter_map(|link| {
                    link.url.map(|url| PublicLink {
                        kind: link.kind.as_str(),
                        label: link.label,
                        url,
                    })
                })
                .collect(),
            cookie_notice,
            hide_powered_by: self.hide_powered_by(),
        }
    }
}

impl Server {
    pub async fn account_brand(
        &self,
        account_id: u32,
        lang: Option<String>,
    ) -> trc::Result<Option<LocalizedBrand>> {
        match lang {
            Some(lang) => self
                .brand(BrandScope::Account(account_id))
                .await
                .map(|brand| Some(LocalizedBrand { brand, lang })),
            None => Ok(None),
        }
    }
}

impl Serialize for LocalizedBrand {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.brand.public(&self.lang).serialize(serializer)
    }
}

impl fmt::Debug for LocalizedBrand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalizedBrand")
            .field("key", &self.brand.key)
            .field("lang", &self.lang)
            .finish()
    }
}

