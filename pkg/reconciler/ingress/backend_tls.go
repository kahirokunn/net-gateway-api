/*
Copyright 2026 The Knative Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package ingress

import (
	"context"
	"fmt"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrs "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/utils/ptr"
	gatewayapi "sigs.k8s.io/gateway-api/apis/v1"

	"knative.dev/net-gateway-api/pkg/reconciler/ingress/config"
	"knative.dev/net-gateway-api/pkg/reconciler/ingress/resources"
	"knative.dev/networking/pkg/apis/networking"
	"knative.dev/networking/pkg/apis/networking/v1alpha1"
	"knative.dev/pkg/controller"
	"knative.dev/pkg/kmeta"
)

// Serving sets both revision headers on its HTTPS splits. Port 443 alone
// doesn't identify a backend that presents the Knative routing certificate.
func revisionTLSBackends(ing *v1alpha1.Ingress) sets.Set[string] {
	names := sets.New[string]()
	for _, rule := range ing.Spec.Rules {
		for _, path := range rule.HTTP.Paths {
			for _, split := range path.Splits {
				if split.ServiceNamespace == ing.Namespace && split.ServicePort.IntValue() == networking.ServiceHTTPSPort &&
					split.AppendHeaders["Knative-Serving-Revision"] == split.ServiceName &&
					split.AppendHeaders["Knative-Serving-Namespace"] == ing.Namespace {
					names.Insert(split.ServiceName)
				}
			}
		}
	}
	return names
}

// A Route and its DomainMappings can refer to the same Service. Each Ingress
// gets a non-controlling owner reference on one shared policy, so deleting
// one Ingress cannot garbage-collect another Ingress's trust configuration.
func (c *Reconciler) reconcileBackendTLS(ctx context.Context, ing *v1alpha1.Ingress) (map[string]*gatewayapi.BackendTLSPolicy, error) {
	cfg := config.FromContext(ctx)
	ca := cfg.GatewayPlugin.SystemInternalTLSCAConfigMap
	manageTrust := ca != "" && cfg.Network.SystemInternalTLSEnabled()
	policies, err := c.backendTLSPolicyLister.BackendTLSPolicies(ing.Namespace).List(labels.Everything())
	if err != nil {
		return nil, err
	}
	// After configuration removal, existing policies still need to track
	// which Ingresses use them, but their trust settings must not change.
	if !manageTrust && len(policies) == 0 {
		return nil, nil
	}

	backends := revisionTLSBackends(ing)
	// Check all names and targets before writing any policy. A nil entry
	// means the requested policy was not found in the namespace.
	current := make(map[string]*gatewayapi.BackendTLSPolicy, len(backends))
	for service := range backends {
		current[resources.BackendTLSPolicyName(service)] = nil
	}
	stale := make(map[string]*gatewayapi.BackendTLSPolicy)
	for _, policy := range policies {
		available := policy.DeletionTimestamp == nil && managedBackendTLSPolicy(policy)
		if !manageTrust && !available {
			continue
		}
		if _, wanted := current[policy.Name]; wanted {
			if !available {
				return nil, fmt.Errorf("BackendTLSPolicy %s/%s is unavailable or managed externally", policy.Namespace, policy.Name)
			}
			current[policy.Name] = policy
			continue
		}
		if available {
			if hasIngressOwner(policy, ing) {
				stale[policy.Name] = policy
			}
			continue
		}
		for _, target := range policy.Spec.TargetRefs {
			if backends.Has(string(target.Name)) && target.Group == "" && target.Kind == "Service" &&
				(target.SectionName == nil || *target.SectionName == networking.ServicePortNameHTTPS) {
				return nil, fmt.Errorf("BackendTLSPolicy %s/%s already targets the HTTPS port of Service %s", policy.Namespace, policy.Name, target.Name)
			}
		}
	}

	client := c.gwapiclient.GatewayV1().BackendTLSPolicies(ing.Namespace)
	for _, service := range sets.List(backends) {
		desired := resources.MakeBackendTLSPolicy(ing, service, ca)
		existing := current[desired.Name]
		if existing == nil {
			if !manageTrust {
				continue
			}
			if _, err := client.Create(ctx, desired, metav1.CreateOptions{}); err != nil {
				return nil, fmt.Errorf("create BackendTLSPolicy %s: %w", desired.Name, err)
			}
			continue
		}

		owned := hasIngressOwner(existing, ing)
		specChanged := manageTrust && !equality.Semantic.DeepEqual(existing.Spec, desired.Spec)
		if owned && !specChanged {
			continue
		}
		updated := existing.DeepCopy()
		if specChanged {
			updated.Spec = desired.Spec
		}
		if !owned {
			updated.OwnerReferences = append(updated.OwnerReferences, desired.OwnerReferences...)
		}
		if _, err := client.Update(ctx, updated, metav1.UpdateOptions{}); err != nil {
			return nil, fmt.Errorf("update BackendTLSPolicy %s: %w", desired.Name, err)
		}
	}
	return stale, nil
}

func backendTLSPolicyWriteError(err error) error {
	// A different Ingress may have acquired the shared policy. Let the
	// informer catch up before retrying without changing readiness.
	if apierrs.IsAlreadyExists(err) || apierrs.IsConflict(err) {
		return controller.NewRequeueAfter(time.Second)
	}
	return err
}

func retainBackendTLSPolicies(stale map[string]*gatewayapi.BackendTLSPolicy, route *gatewayapi.HTTPRoute) {
	if len(stale) == 0 {
		return
	}
	for _, rule := range route.Spec.Rules {
		for _, ref := range rule.BackendRefs {
			id := identityForBackend(route.Namespace, ref)
			if id.group == "" && id.kind == "Service" && id.namespace == route.Namespace && id.port == networking.ServiceHTTPSPort {
				delete(stale, resources.BackendTLSPolicyName(string(id.name)))
			}
		}
	}
}

func (c *Reconciler) releaseBackendTLSPolicy(ctx context.Context, ing *v1alpha1.Ingress, policy *gatewayapi.BackendTLSPolicy) error {
	client := c.gwapiclient.GatewayV1().BackendTLSPolicies(ing.Namespace)
	if len(policy.OwnerReferences) > 1 {
		updated := policy.DeepCopy()
		updated.OwnerReferences = slices.DeleteFunc(updated.OwnerReferences, func(ref metav1.OwnerReference) bool {
			return ref.UID == ing.UID
		})
		_, err := client.Update(ctx, updated, metav1.UpdateOptions{})
		return err
	}

	// A different Ingress may have acquired this policy since the cache read.
	err := client.Delete(ctx, policy.Name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{
		UID: &policy.UID, ResourceVersion: &policy.ResourceVersion,
	}})
	if apierrs.IsNotFound(err) {
		return nil
	}
	return err
}

func managedBackendTLSPolicy(policy *gatewayapi.BackendTLSPolicy) bool {
	if policy.Labels[resources.ManagedByLabel] != resources.PolicyManager || len(policy.OwnerReferences) == 0 {
		return false
	}
	refs := policy.Spec.TargetRefs
	if len(refs) != 1 || refs[0].Group != "" || refs[0].Kind != "Service" || policy.Name != resources.BackendTLSPolicyName(string(refs[0].Name)) {
		return false
	}
	for _, ref := range policy.OwnerReferences {
		if !isIngressRef(ref) || ptr.Deref(ref.Controller, false) {
			return false
		}
	}
	return true
}

func isIngressRef(ref metav1.OwnerReference) bool {
	gvk := (&v1alpha1.Ingress{}).GetGroupVersionKind()
	return ref.APIVersion == gvk.GroupVersion().String() && ref.Kind == gvk.Kind
}

func hasIngressOwner(policy *gatewayapi.BackendTLSPolicy, ing *v1alpha1.Ingress) bool {
	return slices.ContainsFunc(policy.OwnerReferences, func(ref metav1.OwnerReference) bool {
		return ref.UID == ing.UID && ref.Name == ing.Name
	})
}

func enqueuePolicyOwners(obj interface{}, enqueue func(types.NamespacedName)) {
	meta, err := kmeta.DeletionHandlingAccessor(obj)
	if err != nil || meta.GetLabels()[resources.ManagedByLabel] != resources.PolicyManager {
		return
	}
	for _, owner := range meta.GetOwnerReferences() {
		if isIngressRef(owner) {
			enqueue(types.NamespacedName{Namespace: meta.GetNamespace(), Name: owner.Name})
		}
	}
}
