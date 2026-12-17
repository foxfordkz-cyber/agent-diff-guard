from django.db import models


class Customer(models.Model):
    name = models.CharField(max_length=200)


class Order(models.Model):
    customer = models.ForeignKey(Customer, on_delete=models.CASCADE)


class LineItem(models.Model):
    order = models.ForeignKey(Order, on_delete=models.CASCADE)
