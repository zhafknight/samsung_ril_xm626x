#include "ril_nitz.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

/* MCC -> timezone table copied from the blob (234 x {mcc, name, iso} at
 * 0xb00c4); get_timezoneId_from_TimezoneIdTable 0x50630 returns the name. */
static const struct { const char *mcc, *zone; } kZones[] = {
    {"202", "Europe!Athens"},
    {"204", "Europe!Amsterdam"},
    {"206", "Europe!Luxembourg"},
    {"208", "Europe!Paris"},
    {"212", "Europe!Monaco"},
    {"213", "Europe!Andorra"},
    {"214", "Europe!Madrid"},
    {"216", "Europe!Budapest"},
    {"218", "Europe!Sarajevo"},
    {"219", "Europe!Zagreb"},
    {"220", "Europe!Belgrade"},
    {"222", "Europe!Rome"},
    {"225", "Europe!Vatican"},
    {"226", "Europe!Bucharest"},
    {"228", "Europe!Zurich"},
    {"230", "Europe!Prague"},
    {"231", "Europe!Bratislava"},
    {"232", "Europe!Vienna"},
    {"234", "Europe!London"},
    {"235", "Europe!London"},
    {"238", "Europe!Copenhagen"},
    {"240", "Europe!Stockholm"},
    {"242", "Europe!Oslo"},
    {"244", "Europe!Helsinki"},
    {"246", "Europe!Vilnius"},
    {"247", "Europe!Riga"},
    {"248", "Europe!Tallinn"},
    {"250", ""},
    {"255", "Europe!Kiev"},
    {"257", "Europe!Minsk"},
    {"259", "Europe!Chisinau"},
    {"260", "Europe!Warsaw"},
    {"262", "Europe!Berlin"},
    {"266", "Europe!Gibraltar"},
    {"268", "Europe!Lisbon"},
    {"270", "Europe!Luxembourg"},
    {"272", "Europe!Dublin"},
    {"274", "Atlantic!Reykjavik"},
    {"276", "Europe!Tirane"},
    {"278", "Europe!Malta"},
    {"280", "Asia!Nicosia"},
    {"282", "Asia!Tbilisi"},
    {"283", "Asia!Yerevan"},
    {"284", "Europe!Sofia"},
    {"286", "Europe!Istanbul"},
    {"288", "Europe!Copenhagen"},
    {"289", ""},
    {"290", "America!Godthab"},
    {"292", "Europe!San_Marino"},
    {"293", "Europe!Ljubljana"},
    {"294", "Europe!Skopje"},
    {"295", "Europe!Vaduz"},
    {"297", "Europe!Podgorica"},
    {"302", ""},
    {"308", "America!Miquelon"},
    {"310", ""},
    {"311", ""},
    {"312", ""},
    {"313", ""},
    {"314", ""},
    {"315", ""},
    {"316", ""},
    {"330", "America!Puerto_Rico"},
    {"332", "America!St_Thomas"},
    {"334", ""},
    {"338", "America!Jamaica"},
    {"340", "America!Guadeloupe"},
    {"342", "America!Barbados"},
    {"344", "America!Antigua"},
    {"346", "America!Cayman"},
    {"348", "America!Tortola"},
    {"350", "Atlantic!Bermuda"},
    {"352", "America!Grenada"},
    {"354", "America!Montserrat"},
    {"356", "America!St_Kitts"},
    {"358", "America!St_Lucia"},
    {"360", "America!St_Vincent"},
    {"362", "America!Aruba"},
    {"363", "America!Aruba"},
    {"364", "America!Nassau"},
    {"365", "America!Anguilla"},
    {"366", "America!Dominica"},
    {"368", "America!Havana"},
    {"370", "America!Santo_Domingo"},
    {"372", "America!Port-au-Prince"},
    {"374", "America!Port_of_Spain"},
    {"376", "America!Grand_Turk"},
    {"400", "Asia!Baku"},
    {"401", "Asia!Almaty"},
    {"402", "Asia!Thimphu"},
    {"404", "Asia!Kolkata"},
    {"405", "Asia!Kolkata"},
    {"410", "Asia!Karachi"},
    {"412", "Asia!Kabul"},
    {"413", "Asia!Colombo"},
    {"414", "Asia!Rangoon"},
    {"415", "Asia!Beirut"},
    {"416", "Asia!Amman"},
    {"417", "Asia!Damascus"},
    {"418", "Asia!Baghdad"},
    {"419", "Asia!Kuwait"},
    {"420", "Asia!Riyadh"},
    {"421", "Asia!Aden"},
    {"422", "Asia!Muscat"},
    {"423", "Asia!Muscat"},
    {"424", "Asia!Dubai"},
    {"425", "Asia!Jerusalem"},
    {"426", "Asia!Bahrain"},
    {"427", "Asia!Qatar"},
    {"428", ""},
    {"429", "Asia!Kathmandu"},
    {"430", "Asia!Dubai"},
    {"431", "Asia!Dubai"},
    {"432", "Asia!Tehran"},
    {"434", "Asia!Tashkent"},
    {"436", "Asia!Dushanbe"},
    {"437", "Asia!Bishkek"},
    {"438", "Asia!Ashgabat"},
    {"440", "Asia!Tokyo"},
    {"441", "Asia!Tokyo"},
    {"450", "Asia!Seoul"},
    {"452", "Asia!Ho_Chi_Minh"},
    {"454", "Asia!Hong_Kong"},
    {"455", "Asia!Macao"},
    {"456", "Asia!Phnom_Penh"},
    {"457", "Asia!Vientiane"},
    {"460", "Asia!Shanghai"},
    {"461", "Asia!Shanghai"},
    {"466", "Asia!Taipei"},
    {"467", "Asia!Pyongyang"},
    {"470", "Asia!Dhaka"},
    {"472", "Indian!Maldives"},
    {"502", "Asia!Kuala_Lumpur"},
    {"505", ""},
    {"510", ""},
    {"514", "Asia!Dili"},
    {"515", "Asia!Manila"},
    {"520", "Asia!Bangkok"},
    {"525", "Asia!Singapore"},
    {"528", "Asia!Brunei"},
    {"530", "Pacific!Auckland"},
    {"534", "Pacific!Saipan"},
    {"535", "Pacific!Guam"},
    {"536", "Pacific!Nauru"},
    {"537", "Pacific!Port_Moresby"},
    {"539", "Pacific!Tongatapu"},
    {"540", "Pacific!Guadalcanal"},
    {"541", "Pacific!Efate"},
    {"542", "Pacific!Fiji"},
    {"543", "Pacific!Wallis"},
    {"544", "Pacific!Pago_Pago"},
    {"545", ""},
    {"546", "Pacific!Noumea"},
    {"547", ""},
    {"548", "Pacific!Rarotonga"},
    {"549", "Pacific!Apia"},
    {"550", ""},
    {"551", "Pacific!Majuro"},
    {"552", "Pacific!Palau"},
    {"602", "Africa!Cairo"},
    {"603", "Africa!Algiers"},
    {"604", "Africa!Casablanca"},
    {"605", "Africa!Tunis"},
    {"606", "Africa!Tripoli"},
    {"607", "Africa!Banjul"},
    {"608", "Africa!Dakar"},
    {"609", "Africa!Nouakchott"},
    {"610", "Africa!Bamako"},
    {"611", "Africa!Conakry"},
    {"612", "Africa!Abidjan"},
    {"613", "Africa!Ouagadougou"},
    {"614", "Africa!Niamey"},
    {"615", "Africa!Lome"},
    {"616", "Africa!Porto-Novo"},
    {"617", "Indian!Mauritius"},
    {"618", "Africa!Monrovia"},
    {"619", "Africa!Freetown"},
    {"620", "Africa!Accra"},
    {"621", "Africa!Lagos"},
    {"622", "Africa!Ndjamena"},
    {"623", "Africa!Bangui"},
    {"624", "Africa!Douala"},
    {"625", "Atlantic!Cape_Verde"},
    {"626", "Africa!Sao_Tome"},
    {"627", "Africa!Malabo"},
    {"628", "Africa!Libreville"},
    {"629", "Africa!Brazzaville"},
    {"630", ""},
    {"631", "Africa!Luanda"},
    {"632", "Africa!Bissau"},
    {"633", "Indian!Mahe"},
    {"634", "Africa!Khartoum"},
    {"635", "Africa!Kigali"},
    {"636", "Africa!Addis_Ababa"},
    {"637", "Africa!Mogadishu"},
    {"638", "Africa!Djibouti"},
    {"639", "Africa!Nairobi"},
    {"640", "Africa!Dar_es_Salaam"},
    {"641", "Africa!Kampala"},
    {"642", "Africa!Bujumbura"},
    {"643", "Africa!Maputo"},
    {"645", "Africa!Lusaka"},
    {"646", "Indian!Antananarivo"},
    {"647", "Indian!Reunion"},
    {"648", "Africa!Harare"},
    {"649", "Africa!Windhoek"},
    {"650", "Africa!Blantyre"},
    {"651", "Africa!Maseru"},
    {"652", "Africa!Gaborone"},
    {"653", "Africa!Mbabane"},
    {"654", "Indian!Comoro"},
    {"655", "Africa!Johannesburg"},
    {"657", "Africa!Asmara"},
    {"702", "America!Belize"},
    {"704", "America!Guatemala"},
    {"706", "America!El_Salvador"},
    {"708", "America!Tegucigalpa"},
    {"710", "America!Managua"},
    {"712", "America!Costa_Rica"},
    {"714", "America!Panama"},
    {"716", "America!Lima"},
    {"722", "America!Argentina!Buenos_Aires"},
    {"724", ""},
    {"730", "America!Santiago"},
    {"732", "America!Bogota"},
    {"734", "America!Caracas"},
    {"736", "America!La_Paz"},
    {"738", "America!Guyana"},
    {"740", "America!Guayaquil"},
    {"742", "America!Cayenne"},
    {"744", "America!Asuncion"},
    {"746", "America!Paramaribo"},
    {"748", "America!Montevideo"},
    {"750", "Atlantic!Stanley"},
};

static pthread_mutex_t g_nitz_lock = PTHREAD_MUTEX_INITIALIZER;
/* updateNitzTime context at blob offset 0x132. */
static uint8_t g_ctx[0x2b];

static const char *zone_for_mcc(const char *mcc) {
    for (size_t i = 0; i < sizeof(kZones) / sizeof(kZones[0]); ++i)
        if (strcmp(kZones[i].mcc, mcc) == 0) return kZones[i].zone;
    return "";
}

int ril_nitz_decode(const uint8_t *p, size_t n, char *out, size_t capacity) {
    /* RxMISC_ResTimeInfo 0x56ac0: NOTI with frame length > 16. */
    if (!p || n < 10 || !out || capacity < 65) return 0;
    if (!(p[0] == 1 || p[0] == 2 || p[0] == 5)) return 0;
    uint8_t ext[32] = {0};
    memcpy(ext, p, n < sizeof(ext) ? n : sizeof(ext));
    pthread_mutex_lock(&g_nitz_lock);
    uint8_t *ctx = g_ctx;
    uint8_t old = ctx[0];
    char mcc[4] = {0};
    memcpy(mcc, ext + 12, 3);
    if (ext[0] == 5) {
        /* SecNativeFeature_getEnableStatus(...) is 0 without a CSC feature
         * file, so the blob substitutes the current UTC time. */
        time_t now = time(NULL);
        struct tm tm;
        gmtime_r(&now, &tm);
        ctx[2] = (uint8_t)(tm.tm_year + 0x9c);
        ctx[3] = (uint8_t)(tm.tm_mon + 1);
        ctx[4] = (uint8_t)tm.tm_mday;
        ctx[5] = (uint8_t)tm.tm_hour;
        ctx[6] = (uint8_t)tm.tm_min;
        ctx[7] = (uint8_t)tm.tm_sec;
    } else {
        memcpy(ctx + 2, ext + 2, 6);
    }
    ctx[8] = ext[8];
    if (ext[1] != 0) ctx[9] = ext[9];
    else if (!(old == 0 && ext[11] == 1)) ctx[9] = 0;
    ctx[0] = ext[11];
    char *zone = (char *)ctx + 0xb;
    memset(zone, 0, 0x20);
    strncpy(zone, zone_for_mcc(mcc), 0x1f);
    if (zone[0] == 0) memcpy(zone, mcc, 3);
    if (strcmp(mcc, "250") == 0) {
        ctx[9] = 0;
        if (ctx[8] == 0x10) strncpy(zone, "Europe!Moscow", 0x1f);
    }
    int tz = (int8_t)ctx[8];
    char text[160];
    snprintf(text, sizeof(text), "%02d/%02d/%02d,%02d:%02d:%02d%s%02d,%02d,%s",
             (int8_t)ctx[2], (int8_t)ctx[3], (int8_t)ctx[4], (int8_t)ctx[5],
             (int8_t)ctx[6], (int8_t)ctx[7], tz < 0 ? "-" : "+",
             (tz < 0 ? -tz : tz) & 0xff, (int8_t)ctx[9], zone);
    /* The blob sprintf()s into a 65-byte buffer and always reports 65. */
    memset(out, 0, 65);
    memcpy(out, text, strnlen(text, 64));
    pthread_mutex_unlock(&g_nitz_lock);
    return 65;
}
