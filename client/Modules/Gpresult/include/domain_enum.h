#ifndef DOMAIN_ENUM_H
#define DOMAIN_ENUM_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * `gpresult domain` — sweep every GPO-related ACL the caller's token touches.
 * See PLAN-DOMAIN.md for the full design.
 */
void GpresultDomainSweep(int verbose);

#ifdef __cplusplus
}
#endif

#endif /* DOMAIN_ENUM_H */
